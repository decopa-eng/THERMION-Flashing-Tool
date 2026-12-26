#include "optimization.hpp"
#include <algorithm>
namespace thermion::protocol::optimization {
Result<Proposal> Negotiation::begin(Engine engine,Facts f,std::uint64_t gen,unsigned index,
    core::Tick now,core::Tick duration,const core::CancellationToken& token)noexcept{
    if(begun_||retired_)return std::unexpected(Error::retired);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    // Keep the direct ROM-only admission independent of the descriptive matrix.
    if(engine!=Engine::rom||availability(engine)!=EngineAvailability::rom_host_model_only||
       f.security!=Evidence::yes||f.geometry!=Evidence::yes||
       f.identity!=Evidence::yes||f.isolation!=Evidence::yes||f.link_profile!=Evidence::yes)
        return std::unexpected(Error::denied);
    const auto end=core::add(now,duration);
    if(gen==0||index>=rates.size()||duration==0||duration>10000000||!end)return std::unexpected(Error::invalid);
    try{owner_=std::make_shared<const int>(0);}catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    baud_=rates[index];generation_=gen;token_=token;start_=now;end_=*end;begun_=true;
    return Proposal(baud_,generation_,owner_);
}
Result<std::uint32_t> Negotiation::confirm(Proposal p,std::uint64_t gen,Evidence reply,Evidence probe,core::Tick now)noexcept{
    if(!begun_||retired_)return std::unexpected(Error::retired);
    retired_=true;
    if(token_.cancelled())return std::unexpected(Error::cancelled);
    if(now<start_)return std::unexpected(Error::regression);
    if(now>=end_)return std::unexpected(Error::timeout);
    if(p.owner_!=owner_||p.baud_!=baud_||p.generation_!=generation_||gen!=generation_)
        return std::unexpected(Error::stale);
    if(reply!=Evidence::yes||probe!=Evidence::yes)return std::unexpected(Error::denied);
    return p.baud_;
}
namespace {
constexpr std::byte b(unsigned x)noexcept{return static_cast<std::byte>(x&255u);}
constexpr unsigned u(std::byte x)noexcept{return std::to_integer<unsigned>(x);}
class Bits {
    Encoded& out_;
    unsigned bit_{};
public:
    explicit Bits(Encoded& o):out_(o){}
    bool put(unsigned value,unsigned n)noexcept{
        for(unsigned k=0;k<n;++k){
            if(bit_==0){if(out_.size>=output_cap-4)return false;out_.data[out_.size++]=b(0);}
            if((value>>k)&1u)out_.data[out_.size-1]|=b(1u<<bit_);
            bit_=(bit_+1)%8;
        }
        return true;
    }
    bool symbol(unsigned s)noexcept{
        unsigned code=0,n=0;
        if(s<=143){code=0x30+s;n=8;}
        else if(s<=255){code=0x190+s-144;n=9;}
        else if(s<=279){code=s-256;n=7;}
        else {code=0xc0+s-280;n=8;}
        unsigned reverse=0;for(unsigned k=0;k<n;++k)reverse=(reverse<<1)|((code>>k)&1u);
        return put(reverse,n);
    }
    bool run(unsigned n)noexcept{
        // RFC1951 literal/length alphabet, only distance one is generated.
        constexpr std::array<unsigned,29> base{3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
        constexpr std::array<unsigned,29> extra{0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
        unsigned i=28;while(base[i]>n)--i;
        return symbol(257+i)&&put(n-base[i],extra[i])&&put(0,5);
    }
};
void checksum(Encoded& out,std::span<const std::byte> in)noexcept{
    unsigned a=1,c=0;
    for(auto x:in){a=(a+u(x))%65521;c=(c+a)%65521;}
    const auto v=(c<<16)|a;
    for(unsigned j=0;j<4;++j)out.data[out.size++]=b(v>>(24-8*j));
}
}
Result<Encoded> encode(std::span<const std::byte> in,const core::CancellationToken& token)noexcept{
    if(in.empty()||in.size()>input_cap)return std::unexpected(Error::invalid);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    Encoded out{};out.data[0]=b(0x78);out.data[1]=b(0x01);out.size=2;
    Bits bits(out);bool ok=bits.put(3,3);
    for(std::size_t i=0;ok&&i<in.size();){
        if(token.cancelled())return std::unexpected(Error::cancelled);
        unsigned run=0;
        if(i!=0&&in[i]==in[i-1]){
            while(run<258&&i+run<in.size()&&in[i+run]==in[i-1])++run;
        }
        if(run>=3){ok=bits.run(run);i+=run;}else{ok=bits.symbol(u(in[i]));++i;}
    }
    if(ok)ok=bits.symbol(256);
    if(ok&&out.size+4<in.size()+11){out.compressed=true;}
    else{
        // Single stored block, exact LEN/NLEN; worst-case expansion eleven bytes.
        out.size=2;out.data[out.size++]=b(1);
        const auto n=static_cast<unsigned>(in.size()),inv=n^0xffffu;
        out.data[out.size++]=b(n);out.data[out.size++]=b(n>>8);
        out.data[out.size++]=b(inv);out.data[out.size++]=b(inv>>8);
        std::copy(in.begin(),in.end(),out.data.begin()+static_cast<std::ptrdiff_t>(out.size));out.size+=in.size();
    }
    checksum(out,in);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    return out;
}
}
