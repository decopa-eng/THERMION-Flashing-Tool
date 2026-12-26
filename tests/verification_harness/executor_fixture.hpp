#pragma once
#include "executor.hpp"
#include <thermion/backup/vault.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
namespace p=thermion::policy;
namespace m=thermion::planner;
namespace c=thermion::core;
namespace i=thermion::image;
namespace x=thermion::executor;
namespace j=thermion::journal;
namespace v=thermion::verification;
namespace k=thermion::backup;
using Buffer=std::vector<std::byte>;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
void le(Buffer& b,std::size_t pos,std::uint32_t value,unsigned count){
    for(unsigned k=0;k<count;++k)b[pos+k]=static_cast<std::byte>((value>>(8*k))&255u);
}
Buffer table(){
    struct Part{unsigned type,sub,offset,size;const char* label;};
    constexpr std::array<Part,6> entries{{
        {1,2,0x9000,0x5000,"nvs"},{1,0,0xe000,0x2000,"otadata"},
        {0,16,0x10000,0x1e0000,"app0"},{0,17,0x1f0000,0x1e0000,"app1"},
        {1,130,0x3d0000,0x2f000,"spiffs"},{1,3,0x3ff000,0x1000,"coredump"}}};
    Buffer b(3072,std::byte{255});
    for(std::size_t j=0;j<entries.size();++j){
        const auto& x=entries[j];const auto o=j*32;
        std::fill_n(b.begin()+static_cast<std::ptrdiff_t>(o),32,std::byte{0});
        le(b,o,0x50aa,2);le(b,o+2,x.type,1);le(b,o+3,x.sub,1);
        le(b,o+4,x.offset,4);le(b,o+8,x.size,4);
        for(std::size_t k=0;x.label[k]!='\0';++k)b[o+12+k]=static_cast<std::byte>(static_cast<unsigned char>(x.label[k]));
    }
    le(b,192,0xebeb,2);std::fill_n(b.begin()+208,16,std::byte{0x42});return b;
}
class TableOracle final:public i::DigestVerifier{
    const Buffer reference_=table();
public:
    i::DigestResult verify(i::Algorithm algo,i::Bytes data,i::Bytes tag)const noexcept override{
        return algo==i::Algorithm::md5&&data.size()==192&&tag.size()==16&&
            std::equal(data.begin(),data.end(),reference_.begin())&&
            std::all_of(tag.begin(),tag.end(),[](auto b){return b==std::byte{0x42};})
            ?i::DigestResult::match:i::DigestResult::mismatch;
    }
};
struct Fixture{
    Buffer payload=Buffer(m::payload_bytes,std::byte{0x55});
    Buffer expected=Buffer(m::geometry,std::byte{0x37});
    Fixture(){
        // Independent explicit offsets and lengths, not computed from the plan.
        const auto t=table();std::copy(t.begin(),t.end(),payload.begin()+21648);
        std::fill_n(payload.begin()+24720,28672,std::byte{255});
        std::copy_n(payload.begin(),21648,expected.begin());
        std::copy(t.begin(),t.end(),expected.begin()+0x8000);
        std::fill_n(expected.begin()+0x9000,28672,std::byte{255});
        std::copy_n(payload.begin()+53392,1318176,expected.begin()+0x10000);
    }
};
c::OwnedBytes own(const Buffer& b){auto x=c::OwnedBytes::copy_of(b,b.size());CHECK(x);return std::move(*x);}
p::Binding make_binding(std::uint32_t steps,std::uint64_t gen){
    p::Binding b{};b.device=71;b.generation=gen;b.provider=81;b.operation=91;b.geometry=m::geometry;b.steps=steps;
    b.qualification={21,21,41,41,5,0x400000,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,100000};
    // Synthetic identifiers only, not cryptographic digests or real trust.
    b.package[0]=std::byte{1};b.plan[0]=std::byte{2};b.before[0]=std::byte{3};b.backup[0]=std::byte{4};b.journal[0]=std::byte{5};return b;
}

p::Receipts make_receipts(const p::Binding& b,std::uint32_t step){
    constexpr std::array<p::Source,14> sources{p::Source::package,p::Source::planner,p::Source::session,p::Source::policy,
        p::Source::policy,p::Source::consent,p::Source::backup,p::Source::planner,p::Source::consent,p::Source::journal,
        p::Source::provider,p::Source::verification,p::Source::cancellation,p::Source::policy};
    p::Receipts rs{};for(std::size_t j=0;j<rs.size();++j)
        rs[j]={static_cast<p::Prerequisite>(j),sources[j],p::Observation::yes,b,100+j,100000,(j==9||j==11)?step:p::no_step};
    return rs;
}
p::GuardReceipt make_proof(const p::Binding& b,p::Guard g,p::State from,p::Event event,std::uint32_t step=p::no_step){
    return {g,p::Observation::yes,b,1000+static_cast<unsigned>(g),100000,from,event,step};
}
bool transition(p::ModelPolicy& model,const p::Binding& b,p::Event event,c::Tick& tick,const c::CancellationToken& token){
    const auto* e=p::find_edge(model.state(),event);CHECK(e);
    return model.advance(event,make_proof(b,e->guard,model.state(),event),++tick,token).has_value();
}

enum class Fault {none,retry,retry_twice,retry_changed,uncertain,partial,ack_only,cancel,stale,corrupt_journal,deny_receipt};
enum class ReadFault {none,ack_only,omit_last};
struct Clock final:c::Clock {mutable c::Tick tick=1;void* context{};void(*sample)(void*)noexcept{};c::Result<c::Tick> now()const noexcept override{if(sample)sample(context);return tick++;}};
struct Journal final:j::Store {
    Buffer data;bool exists=false,flush_ok=true;
    j::Facts facts()const noexcept override{return {true,true,true,true};}
    j::Result<void> create_new(std::uint64_t)noexcept override{if(exists)return std::unexpected(j::Error::denied);exists=true;return {};}
    j::Result<std::size_t> size()const noexcept override{return data.size();}
    j::Result<std::size_t> append(std::span<const std::byte> a)noexcept override{try{data.insert(data.end(),a.begin(),a.end());return a.size();}catch(...){return std::unexpected(j::Error::allocation);}}
    j::Result<void> flush()noexcept override{if(!flush_ok)return std::unexpected(j::Error::io);return {};}
    j::Result<std::size_t> read(std::size_t off,std::span<std::byte> a)noexcept override{if(off>data.size()||a.size()>data.size()-off)return std::unexpected(j::Error::io);std::copy_n(data.begin()+off,a.size(),a.begin());return a.size();}
};
// Test composition only: an actual model session lease may witness device liveness.
struct LiveWitness {
    virtual ~LiveWitness()=default;
    virtual bool current(const p::Binding&)const noexcept=0;
    virtual void command_completed(unsigned)noexcept=0;
};
struct Device final:x::Device,v::ReadModel,k::ReadModel{
    Buffer bytes;
    p::Binding bound{};v::Binding verify_bound{};k::Identity backup_bound{};
    bool online=true,deny=false,final_corrupt=false;
    unsigned planned_sectors=1;
    std::vector<std::uint32_t> offsets;
    k::Kind backup_kind{k::Kind::pre_operation_full};
    bool rom_live=true;
    LiveWitness* witness{};
    unsigned calls{},fault_at{};Fault fault{};
    ReadFault read_fault{};unsigned read_fault_at_commands{};bool read_fault_seen=false;
    c::CancellationSource& cancel;Journal& journal;
    explicit Device(Buffer b,c::CancellationSource& s,Journal& j):bytes(std::move(b)),cancel(s),journal(j){}
    bool live(const p::Binding& b)const noexcept override{return online&&rom_live&&b==bound&&(!witness||witness->current(b));}
    bool qualified(const v::Binding& b)const noexcept override{return online&&b==verify_bound&&(!witness||witness->current(bound));}
    bool qualified(const k::Identity& b,k::Kind kind)const noexcept override{return online&&b==backup_bound&&kind==backup_kind&&calls==0;}
    c::Result<std::size_t> read(const p::Binding&,std::uint32_t off,std::span<std::byte> out)noexcept override{
        if(read_fault!=ReadFault::none&&!read_fault_seen&&calls==read_fault_at_commands){
            read_fault_seen=true;
            if(read_fault==ReadFault::omit_last){CHECK(!out.empty());std::copy_n(bytes.begin()+off,out.size()-1,out.begin());}
            return out.size();
        }
        std::copy_n(bytes.begin()+off,out.size(),out.begin());return out.size();
    }
    c::Result<std::size_t> read(const v::Binding&,std::uint32_t off,std::span<std::byte> out)noexcept override{std::copy_n(bytes.begin()+off,out.size(),out.begin());if(final_corrupt&&off==0x3f0000)out.back()^=std::byte{1};return out.size();}
    k::Result<std::size_t> read(const k::Identity&,std::uint32_t off,std::span<std::byte> out)noexcept override{std::copy_n(bytes.begin()+off,out.size(),out.begin());return out.size();}
    x::Command mutate(std::uint32_t off,std::span<const std::byte> data)noexcept{
        CHECK(online&&rom_live);
        const auto sector_off=off-off%4096u;
        unsigned index=0;
        if(offsets.empty()){CHECK(off>=0x10000&&off+data.size()<=0x10000+planned_sectors*4096);index=(off-0x10000)/4096u;}
        else{
            const auto it=std::find(offsets.begin(),offsets.end(),sector_off);
            CHECK(it!=offsets.end()&&off+data.size()<=sector_off+4096u);
            index=static_cast<unsigned>(it-offsets.begin());
        }
        const auto intent_count=2u+2u*index;
        CHECK(journal.data.size()==intent_count*j::record_bytes&&journal.data[(intent_count-1)*j::record_bytes+6]==std::byte{2});
        ++calls;
        if(calls==fault_at||(fault==Fault::retry_twice&&calls==fault_at+1)){
            switch(fault){
            case Fault::retry:case Fault::retry_twice:return x::Command::proven_no_effect;
            case Fault::retry_changed:bytes[off]^=std::byte{1};return x::Command::proven_no_effect;
            case Fault::uncertain:return x::Command::uncertain;
            case Fault::partial:bytes[off]=data[0];online=false;return x::Command::uncertain;
            case Fault::ack_only:return x::Command::acknowledged;
            case Fault::cancel:(void)cancel.request_cancel();return x::Command::uncertain;
            case Fault::stale:online=false;return x::Command::uncertain;
            case Fault::corrupt_journal:journal.data.back()^=std::byte{1};break;
            case Fault::deny_receipt:deny=true;break;
            default:break;
            }
        }
        std::copy(data.begin(),data.end(),bytes.begin()+off);
        if(witness)witness->command_completed(calls);
        return x::Command::acknowledged;
    }
    x::Command erase_sector(const p::Binding&,std::uint32_t off)noexcept override{x::Sector data{};data.fill(std::byte{255});return mutate(off,data);}
    x::Command program_page(const p::Binding&,std::uint32_t off,std::span<const std::byte,256> data)noexcept override{
        for(std::size_t n=0;n<data.size();++n)CHECK((bytes[off+n]&data[n])==data[n]);
        return mutate(off,data);
    }
};
struct Vault final:k::StoreModel {
    Buffer bytes;bool active=false,published=false;
    k::StorageFacts facts()const noexcept override{return {true,true,true,true,true};}
    k::Result<std::uint64_t> free_bytes()const noexcept override{return 10000000u;}
    k::Result<void> begin(std::uint64_t,std::size_t n)noexcept override{if(published||active)return std::unexpected(k::Error::collision);try{bytes.reserve(n);active=true;return {};}catch(...){return std::unexpected(k::Error::allocation);}}
    k::Result<std::size_t> append(std::span<const std::byte> s)noexcept override{try{bytes.insert(bytes.end(),s.begin(),s.end());return s.size();}catch(...){return std::unexpected(k::Error::allocation);}}
    k::Result<void> seal()noexcept override{return {};}
    k::Result<std::size_t> staged_size()const noexcept override{return bytes.size();}
    k::Result<std::size_t> read_staged(std::size_t off,std::span<std::byte> s)noexcept override{std::copy_n(bytes.begin()+off,s.size(),s.begin());return s.size();}
    k::Result<void> publish_new()noexcept override{published=true;return {};}
    void abandon_staging()noexcept override{active=false;}
    k::Result<std::size_t> committed_size(std::uint64_t)const noexcept override{if(!published)return std::unexpected(k::Error::io);return bytes.size();}
    k::Result<std::size_t> read_committed(std::uint64_t,std::size_t off,std::span<std::byte> s)noexcept override{return read_staged(off,s);}
};
struct Oracle final:p::ModelVerifier,j::Verifier,x::Evidence,v::EvidenceModel{
    Device& dev;Journal& journal;Vault& vault;const k::Receipt& backup;const c::CancellationToken token;
    p::Binding bound{};j::Binding jb{};v::Binding vb{};x::PlanIdentity id{};
    bool admitted=false,deny_initial=false,allow_partial=false,boot_ok=false,consent_live=true;
    Clock* clock{};bool expire_command=false;unsigned receipt_calls{};
    Oracle(Device& d,Journal& j,Vault& v,const k::Receipt& b,c::CancellationToken t):dev(d),journal(j),vault(v),backup(b),token(t){}
    bool accept_live(const p::Binding& b)const noexcept override{return consent_live&&dev.live(b);}
    bool accept_boot_observation(const p::GuardReceipt& r)const noexcept override{auto fresh=bound;++fresh.generation;return boot_ok&&r.binding==fresh&&!dev.rom_live;}
    bool accept(const p::Receipt& r)const noexcept override{
        return admitted&&!dev.deny&&r.binding==bound&&r.verdict==p::Observation::yes&&journal.data.size()>=2*j::record_bytes&&journal.data[(journal.data.size()-j::record_bytes)+6]==std::byte{2}&&(r.step==p::no_step||journal.data.size()==(2u+2u*r.step)*j::record_bytes);
    }
    bool accept(const p::GuardReceipt& r)const noexcept override{
        if(!dev.online)return false;
        if(r.kind==p::Guard::bounded_new_generation_expected_identity||r.kind==p::Guard::report_boot_observed_not_physical_acceptance)return accept_boot_observation(r);
        if(r.binding!=bound)return false;
        if(r.kind==p::Guard::durable_snapshot_full_readback_matches_zero_write_plan){const auto h=thermion::platform::sha256(dev.bytes,token);return bound.steps==0&&h&&*h==id.after;}
        if(r.kind==p::Guard::all_planned_steps_reconciled)return journal.data.size()==(r.step==p::no_step?1u+2u*bound.steps:3u+2u*r.step)*j::record_bytes;
        if(r.kind==p::Guard::strong_full_geometry_after_image_match)return journal.data.size()==(2u+2u*bound.steps)*j::record_bytes;
        return true;
    }
    bool live(const j::Binding& b)const noexcept override{return b==jb&&dev.online;}
    bool planned(const j::Binding& b,const j::Step& s)const noexcept override{return b==jb&&s.index<jb.steps&&s.offset==(dev.offsets.empty()?0x10000+s.index*4096:dev.offsets[s.index])&&s.length==4096;}
    bool readback(const j::Binding& b,const j::Step& s,const j::Digest& d)const noexcept override{
        const auto h=thermion::platform::sha256(std::span<const std::byte>(dev.bytes).subspan(s.offset,s.length),token);
        return b==jb&&h&&*h==d&&d==s.expected;
    }
    bool admit(const p::Binding& b,const x::PlanIdentity& q)const noexcept override{
        return admitted&&!deny_initial&&b==bound&&q.plan==id.plan&&q.before==id.before&&q.after==id.after&&(backup.pre_operation_full()||(allow_partial&&backup.kind()==k::Kind::partial_recovery_full))&&backup.digest()==b.backup&&k::recheck(backup,vault,token).has_value();
    }
    p::Receipts receipts(const p::Binding& b,std::uint32_t step,const j::Digest& head)noexcept override{
        auto rs=make_receipts(b,step);
        ++receipt_calls;
        if(expire_command&&receipt_calls==2){CHECK(clock);rs[0].expires=clock->tick+1;}
        if(journal.data.size()!=(2u+2u*step)*j::record_bytes||!std::equal(head.begin(),head.end(),journal.data.end()-32))rs[9].verdict=p::Observation::no;
        return rs;
    }
    p::GuardReceipt guard(const p::Binding& b,p::State st,p::Event ev,std::uint32_t step)noexcept override{
        auto g=p::Guard::all_planned_steps_reconciled;
        if(step==p::no_step){const auto* e=p::find_edge(st,ev);CHECK(e);g=e->guard;}
        return make_proof(b,g,st,ev,step);
    }
    bool accept(const v::Binding& b)const noexcept override{return b==vb&&dev.online&&journal.data.size()==(bound.steps?(1u+2u*bound.steps)*j::record_bytes:0u);}
};
