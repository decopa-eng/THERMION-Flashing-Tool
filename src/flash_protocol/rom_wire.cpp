#include "rom_wire.hpp"
#include <algorithm>
namespace thermion::protocol::rom {
namespace {
constexpr std::byte b(unsigned x)noexcept{return static_cast<std::byte>(x);}
constexpr unsigned u(std::byte x)noexcept{return std::to_integer<unsigned>(x);}
constexpr std::byte end=b(0xc0),esc=b(0xdb);
constexpr unsigned opcode(Kind k)noexcept{
    switch(k){case Kind::sync:return 8;case Kind::security:return 0x14;case Kind::read:return 0x0e;}
    return 0;
}
void word(std::span<std::byte> s,std::uint32_t n)noexcept{
    for(unsigned j=0;j<4;++j)s[j]=b((n>>(8*j))&255u);
}
std::uint32_t load(std::span<const std::byte> s)noexcept{
    std::uint32_t n=0;for(unsigned j=0;j<4;++j)n|=static_cast<std::uint32_t>(u(s[j]))<<(8*j);return n;
}
}
Result<Packet> Exchange::begin(Kind k,std::span<const std::byte> payload,std::size_t logical,
    core::Tick now,core::Tick duration,const core::CancellationToken& token)noexcept{
    if(started_||retired_)return std::unexpected(Error::retired);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    const auto limit=core::add(now,duration);
    if(!limit||duration==0||duration>10000000||payload.size()>36)return std::unexpected(Error::invalid);
    std::array<std::byte,44> request{};
    request[1]=b(opcode(k));request[2]=b(static_cast<unsigned>(payload.size()));
    std::copy(payload.begin(),payload.end(),request.begin()+8);
    Packet p{};p.bytes[p.size++]=end;
    for(const auto x:std::span<const std::byte>(request).first(8+payload.size())){
        if(x==end||x==esc){p.bytes[p.size++]=esc;p.bytes[p.size++]=x==end?b(0xdc):b(0xdd);}
        else p.bytes[p.size++]=x;
    }
    p.bytes[p.size++]=end;
    token_=token;kind_=k;logical_=logical;last_=now;deadline_=*limit;started_=true;
    return p;
}
Result<Packet> Exchange::sync(core::Tick now,core::Tick duration,const core::CancellationToken& token)noexcept{
    std::array<std::byte,36> payload{};payload.fill(b(0x55));
    payload[0]=b(7);payload[1]=b(7);payload[2]=b(0x12);payload[3]=b(0x20);
    return begin(Kind::sync,payload,0,now,duration,token);
}
Result<Packet> Exchange::security(core::Tick now,core::Tick duration,const core::CancellationToken& token)noexcept{
    return begin(Kind::security,{},20,now,duration,token);
}
Result<Packet> Exchange::read(ReadFacts f,std::uint32_t off,std::uint32_t len,
    core::Tick now,core::Tick duration,const core::CancellationToken& token)noexcept{
    if(started_||retired_)return std::unexpected(Error::retired);
    if(f.normal_rom!=Claim::yes||f.unrestricted!=Claim::yes||f.geometry_verified!=Claim::yes||f.geometry!=0x400000)
        return std::unexpected(Error::denied);
    if(len==0||len>64||!core::ByteRange::make(off,len,f.geometry))return std::unexpected(Error::invalid);
    std::array<std::byte,8> payload{};word(std::span(payload).first(4),off);word(std::span(payload).subspan(4),len);
    return begin(Kind::read,payload,len,now,duration,token);
}
Result<void> Exchange::fail(Error e)noexcept{retired_=true;return std::unexpected(e);}
Result<void> Exchange::check(core::Tick now)noexcept{
    if(!started_||retired_)return std::unexpected(Error::retired);
    if(token_.cancelled())return fail(Error::cancelled);
    if(now<last_)return fail(Error::regression);
    last_=now;if(now>=deadline_)return fail(Error::timeout);return {};
}
Result<void> Exchange::frame()noexcept{
    const auto max_count=kind_==Kind::sync?8u:1u;
    if(count_>=max_count)return fail(Error::unexpected);
    const std::size_t data=kind_==Kind::sync?0u:kind_==Kind::security?20u:64u;
    if(used_<8||u(raw_[0])!=1||u(raw_[1])!=opcode(kind_))return fail(Error::unexpected);
    const auto declared=u(raw_[2])+256u*u(raw_[3]);
    if(declared!=used_-8)return fail(Error::malformed);
    if(declared==4&&u(raw_[8])!=0)return fail(Error::status);
    if(declared!=data+4)return fail(Error::malformed);
    // Conservative admitted ROM candidate: four zero status/reserved bytes.
    for(std::size_t j=8+data;j<used_;++j)if(raw_[j]!=b(0))return fail(Error::status);
    const auto value=load(std::span<const std::byte>(raw_).subspan(4,4));
    if(kind_==Kind::sync&&(value==0||(count_!=0&&value!=reply_.value)))return fail(Error::unexpected);
    if(kind_==Kind::security&&load(std::span<const std::byte>(raw_).subspan(20,4))!=5)return fail(Error::denied);
    reply_.value=value;reply_.size=logical_;
    std::copy_n(raw_.begin()+8,logical_,reply_.data.begin());++count_;return {};
}
Result<void> Exchange::feed(std::span<const std::byte> bytes,core::Tick now)noexcept{
    if(const auto r=check(now);!r)return r;
    for(const auto x:bytes){
        if(token_.cancelled())return fail(Error::cancelled);
        if(count_==(kind_==Kind::sync?8u:1u))return fail(Error::unexpected);
        if(++wire_seen_>(kind_==Kind::sync?8u:1u)*wire_cap)return fail(Error::oversize);
        if(!inside_){if(x!=end)return fail(Error::malformed);inside_=true;continue;}
        if(escape_){
            if(x!=b(0xdc)&&x!=b(0xdd))return fail(Error::malformed);
            if(used_==raw_.size())return fail(Error::oversize);
            raw_[used_++]=x==b(0xdc)?end:esc;escape_=false;continue;
        }
        if(x==esc){escape_=true;continue;}
        if(x==end){
            if(used_==0)return fail(Error::malformed);
            if(const auto r=frame();!r)return r;
            used_=0;inside_=false;continue;
        }
        if(used_==raw_.size())return fail(Error::oversize);
        raw_[used_++]=x;
    }
    return {};
}
Result<Reply> Exchange::finish(core::Tick now)noexcept{
    if(const auto r=check(now);!r)return std::unexpected(r.error());
    retired_=true;
    if(inside_||escape_||count_!=(kind_==Kind::sync?8u:1u))return std::unexpected(Error::incomplete);
    return reply_;
}
}
