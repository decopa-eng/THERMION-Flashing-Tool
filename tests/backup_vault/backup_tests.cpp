#include <thermion/backup/vault.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <type_traits>
namespace b=thermion::backup;
namespace c=thermion::core;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const b::Result<T>& r,b::Error e){CHECK(!r&&r.error()==e);}
constexpr b::Identity id{1,2,3,4,5,b::geometry};
constexpr std::array full{b::Range{0,b::geometry}};
constexpr std::array selected{b::Range{1,7},b::Range{65535,65538},b::Range{b::geometry-1,1}};
std::byte pattern(std::uint32_t off){return static_cast<std::byte>((off*37u+off/13u)&255u);}
struct Source final:b::ReadModel{
    bool live=true,pre=true,short_read=false,corrupt_second=false,zero=false,ack_only=false;
    unsigned reads{},revoke_at{},partial_ack_at{};
    c::CancellationSource* cancel{};
    b::StorageFacts* revoke_storage_on_qualification{};
    bool qualified(const b::Identity& x,b::Kind k)const noexcept override{
        if(revoke_storage_on_qualification)revoke_storage_on_qualification->restricted=false;
        return live&&x==id&&(k!=b::Kind::pre_operation_full||pre);
    }
    b::Result<std::size_t> read(const b::Identity&,std::uint32_t off,std::span<std::byte> out)noexcept override{
        ++reads;
        if(ack_only)return out.size();
        const auto count=partial_ack_at==reads?out.size()-1:out.size();
        for(std::size_t j=0;j<count;++j)out[j]=zero?std::byte{}:pattern(off+static_cast<std::uint32_t>(j));
        if(corrupt_second&&reads==65)out[0]^=std::byte{1};
        if(revoke_at==reads)live=false;
        if(cancel)(void)cancel->request_cancel();
        return short_read?out.size()-1:out.size();
    }
};
enum class Fault{none,begin,short_append,seal,torn,stage_corrupt,publish_lost,publish_ack_only,committed_corrupt,acl_lost,stage_ack_only,stage_partial_ack,committed_ack_only,committed_partial_ack};
struct Store final:b::StoreModel{
    std::map<std::uint64_t,std::vector<std::byte>> saved;
    std::vector<std::byte> staged;
    b::StorageFacts f{true,true,true,true,true};
    std::uint64_t available=10000000,key{};
    bool active=false;
    Fault fault{};
    unsigned begins{},publishes{},abandons{};
    mutable unsigned space_queries{};
    bool space_lost=false;
    c::CancellationSource* cancel_on_publish{};
    b::StorageFacts facts()const noexcept override{return f;}
    b::Result<std::uint64_t> free_bytes()const noexcept override{++space_queries;return space_lost&&space_queries>1?0u:available;}
    b::Result<void> begin(std::uint64_t k,std::size_t n)noexcept override{
        ++begins;
        if(active||saved.contains(k))return std::unexpected(b::Error::collision);
        if(fault==Fault::begin)return std::unexpected(b::Error::io);
        try{staged.clear();staged.reserve(n);}catch(...){return std::unexpected(b::Error::allocation);}
        key=k;active=true;return {};
    }
    b::Result<std::size_t> append(std::span<const std::byte> bytes)noexcept override{
        CHECK(active);
        const auto n=fault==Fault::short_append?bytes.size()-1:bytes.size();
        try{staged.insert(staged.end(),bytes.begin(),bytes.begin()+static_cast<std::ptrdiff_t>(n));}catch(...){return std::unexpected(b::Error::allocation);}
        if(fault==Fault::acl_lost)f.restricted=false;
        return n;
    }
    b::Result<void> seal()noexcept override{
        CHECK(active);
        if(fault==Fault::seal)return std::unexpected(b::Error::io);
        if(fault==Fault::torn)staged.pop_back();
        if(fault==Fault::stage_corrupt)staged[0]^=std::byte{1};
        return {};
    }
    b::Result<std::size_t> staged_size()const noexcept override{return staged.size();}
    b::Result<std::size_t> read_staged(std::size_t off,std::span<std::byte> out)noexcept override{
        if(off>staged.size()||out.size()>staged.size()-off)return std::unexpected(b::Error::io);
        if(fault==Fault::stage_ack_only)return out.size();
        const auto count=fault==Fault::stage_partial_ack?out.size()-1:out.size();
        std::copy_n(staged.begin()+static_cast<std::ptrdiff_t>(off),count,out.begin());return out.size();
    }
    b::Result<void> publish_new()noexcept override{
        CHECK(active);++publishes;
        if(fault==Fault::publish_ack_only)return {};
        try{if(!saved.emplace(key,staged).second)return std::unexpected(b::Error::collision);}
        catch(...){return std::unexpected(b::Error::allocation);}
        if(fault==Fault::committed_corrupt)saved.at(key)[0]^=std::byte{1};
        if(cancel_on_publish)(void)cancel_on_publish->request_cancel();
        if(fault==Fault::publish_lost)return std::unexpected(b::Error::io);
        return {};
    }
    void abandon_staging()noexcept override{++abandons;staged.clear();active=false;}
    b::Result<std::size_t> committed_size(std::uint64_t k)const noexcept override{
        auto it=saved.find(k);if(it==saved.end())return std::unexpected(b::Error::io);return it->second.size();
    }
    b::Result<std::size_t> read_committed(std::uint64_t k,std::size_t off,std::span<std::byte> out)noexcept override{
        auto it=saved.find(k);if(it==saved.end()||off>it->second.size()||out.size()>it->second.size()-off)return std::unexpected(b::Error::io);
        if(fault==Fault::committed_ack_only)return out.size();
        const auto count=fault==Fault::committed_partial_ack?out.size()-1:out.size();
        std::copy_n(it->second.begin()+static_cast<std::ptrdiff_t>(off),count,out.begin());return out.size();
    }
};
int main(){
    static_assert(!std::is_default_constructible_v<b::Receipt>);
    auto source=c::CancellationSource::create();CHECK(source);const auto token=source->token();
    Source src;Store store;
    const auto first=b::capture({id,1,b::Kind::pre_operation_full,full},src,store,token);
    CHECK(first&&first->pre_operation_full()&&first->identity()==id&&first->bytes()==b::record_cap&&src.reads==128);
    CHECK(store.saved.size()==1&&store.saved.at(1).size()==b::record_cap&&!store.active);
    CHECK(b::recheck(*first,store,token));
    constexpr std::array<unsigned,32> golden{0x08,0x19,0x06,0xc4,0x1b,0x81,0x8a,0x56,0x0f,0xce,0xd9,0x16,0xd2,0xad,0x4e,0x6d,0xd6,0xb7,0x60,0x0d,0x4f,0x19,0x80,0x46,0x26,0x77,0xd2,0x06,0x74,0x9f,0x2f,0xe2};
    for(std::size_t j=0;j<golden.size();++j)CHECK(std::to_integer<unsigned>(first->digest()[j])==golden[j]);
    const auto old=store.saved.at(1);
    CHECK(old[0]==std::byte{0x54}&&old[1]==std::byte{0x56}&&old[2]==std::byte{0x42}&&old[3]==std::byte{0x31});
    for(std::uint32_t off=0;off<b::geometry;++off)CHECK(old[b::header_bytes+off]==pattern(off));
    {const auto loaded=b::load_full(*first,store,token);CHECK(loaded&&loaded->view().size()==b::geometry&&std::equal(loaded->view().begin(),loaded->view().end(),old.begin()+b::header_bytes));}
    src.pre=false;
    reject(b::capture({id,2,b::Kind::pre_operation_full,full},src,store,token),b::Error::stale);
    auto partial=b::capture({id,2,b::Kind::partial_recovery_full,full},src,store,token);CHECK(partial&&!partial->pre_operation_full()&&b::recheck(*partial,store,token));
    auto pick=b::capture({id,3,b::Kind::selected,selected},src,store,token);
    CHECK(pick&&!pick->pre_operation_full()&&b::recheck(*pick,store,token));
    std::size_t pos=b::header_bytes;for(auto r:selected)for(std::uint32_t n=0;n<r.length;++n)CHECK(store.saved.at(3)[pos++]==pattern(r.offset+n));
    CHECK(pos==pick->bytes());
    reject(b::load_full(*pick,store,token),b::Error::invalid);
    {const auto loaded=b::load_full(*partial,store,token);CHECK(loaded&&loaded->view().size()==b::geometry);}
    reject(b::capture({id,1,b::Kind::selected,selected},src,store,token),b::Error::collision);
    CHECK(store.saved.at(1)==old);
    src.pre=true;
    unsigned faults=0;
    for(auto f:{Fault::begin,Fault::short_append,Fault::seal,Fault::torn,Fault::stage_corrupt,Fault::publish_lost,Fault::publish_ack_only,Fault::committed_corrupt,Fault::acl_lost}){
        store.fault=f;
        const auto r=b::capture({id,10+faults,b::Kind::selected,selected},src,store,token);
        CHECK(!r&&!store.active&&store.saved.at(1)==old);
        if(f==Fault::publish_lost||f==Fault::publish_ack_only||f==Fault::committed_corrupt)CHECK(r.error()==b::Error::uncertain);
        store.f={true,true,true,true,true};++faults;
    }
    store.fault=Fault::none;
    for(unsigned mask=0;mask<31;++mask){
        store.f={(mask&1u)!=0,(mask&2u)!=0,(mask&4u)!=0,(mask&8u)!=0,(mask&16u)!=0};
        const auto before=src.reads;
        reject(b::capture({id,90,b::Kind::selected,selected},src,store,token),b::Error::unqualified);
        CHECK(src.reads==before);reject(b::recheck(*first,store,token),b::Error::unqualified);
    }
    store.f={true,true,true,true,true};
    src.revoke_storage_on_qualification=&store.f;
    const auto before_revocation=src.reads;
    reject(b::capture({id,90,b::Kind::selected,selected},src,store,token),b::Error::unqualified);
    CHECK(src.reads==before_revocation);src.revoke_storage_on_qualification=nullptr;store.f={true,true,true,true,true};
    store.available=1;const auto reads=src.reads;reject(b::capture({id,90,b::Kind::selected,selected},src,store,token),b::Error::no_space);CHECK(src.reads==reads);
    store.available=10000000;store.space_queries=0;store.space_lost=true;
    const auto starts=store.begins;
    reject(b::capture({id,90,b::Kind::selected,selected},src,store,token),b::Error::no_space);CHECK(store.begins==starts);
    store.space_lost=false;
    const std::array overlap{b::Range{0,8},b::Range{7,1}};
    const std::array outside{b::Range{b::geometry,1}};
    const std::array empty{b::Range{0,0}};
    for(auto ranges:{std::span<const b::Range>(overlap),std::span<const b::Range>(outside),std::span<const b::Range>(empty),std::span<const b::Range>{}})
        reject(b::capture({id,90,b::Kind::selected,ranges},src,store,token),b::Error::invalid);
    reject(b::capture({id,90,b::Kind::pre_operation_full,selected},src,store,token),b::Error::invalid);
    auto other=id;++other.generation;reject(b::capture({other,90,b::Kind::selected,selected},src,store,token),b::Error::stale);
    src.short_read=true;reject(b::capture({id,90,b::Kind::selected,selected},src,store,token),b::Error::io);src.short_read=false;
    src.reads=0;src.corrupt_second=true;reject(b::capture({id,90,b::Kind::pre_operation_full,full},src,store,token),b::Error::integrity);src.corrupt_second=false;
    src.revoke_at=src.reads+1;reject(b::capture({id,90,b::Kind::selected,selected},src,store,token),b::Error::stale);src.live=true;src.revoke_at=0;
    store.saved.at(1)[0]^=std::byte{1};reject(b::load_full(*first,store,token),b::Error::integrity);reject(b::recheck(*first,store,token),b::Error::integrity);store.saved.at(1)=old;
    store.saved.at(1).push_back(std::byte{0});reject(b::recheck(*first,store,token),b::Error::integrity);store.saved.at(1)=old;
    auto cancelled=c::CancellationSource::create();CHECK(cancelled);src.cancel=&*cancelled;
    reject(b::capture({id,90,b::Kind::selected,selected},src,store,cancelled->token()),b::Error::cancelled);src.cancel=nullptr;
    auto late=c::CancellationSource::create();CHECK(late);store.cancel_on_publish=&*late;
    reject(b::capture({id,91,b::Kind::selected,selected},src,store,late->token()),b::Error::uncertain);
    CHECK(store.saved.contains(91)&&!store.active);store.cancel_on_publish=nullptr;
    CHECK(store.saved.at(1)==old&&b::recheck(*first,store,token));
    // A provider can accidentally report a full count without filling its
    // output. Use a single small all-zero range to make stale bytes equal.
    constexpr std::array zeros{b::Range{0,7}};
    const b::Request request{id,1,b::Kind::selected,zeros};
    unsigned false_acks=0;
    {Source s;Store m;s.ack_only=true;
        reject(b::capture(request,s,m,token),b::Error::integrity);CHECK(m.begins==0&&m.saved.empty());++false_acks;}
    {Source s;Store m;s.zero=true;s.partial_ack_at=2;
        reject(b::capture(request,s,m,token),b::Error::integrity);CHECK(m.begins==0&&m.saved.empty());++false_acks;}
    for(auto f:{Fault::stage_ack_only,Fault::stage_partial_ack,Fault::committed_ack_only,Fault::committed_partial_ack}){
        Source s;Store m;s.zero=true;m.fault=f;
        const bool published=f==Fault::committed_ack_only||f==Fault::committed_partial_ack;
        reject(b::capture(request,s,m,token),published?b::Error::uncertain:b::Error::integrity);
        CHECK(!m.active&&m.saved.contains(1)==published);++false_acks;
    }
    {Source s;Store m;s.zero=true;const auto receipt=b::capture(request,s,m,token);CHECK(receipt&&b::recheck(*receipt,m,token));
        for(auto f:{Fault::committed_ack_only,Fault::committed_partial_ack}){
            m.fault=f;reject(b::recheck(*receipt,m,token),b::Error::integrity);++false_acks;
        }
        m.fault=Fault::none;CHECK(b::recheck(*receipt,m,token));}
    std::cout<<"P04_05_BACKUP_PASS storage_denials=31 fault_cases="<<faults<<" false_ack_denials="<<false_acks<<" full_bytes="<<b::geometry<<" retained=1\n";
}
