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
struct Clock final:c::Clock {mutable c::Tick tick=1;c::Result<c::Tick> now()const noexcept override{return tick++;}};
struct Journal final:j::Store {
    Buffer data;bool exists=false,flush_ok=true;
    j::Facts facts()const noexcept override{return {true,true,true,true};}
    j::Result<void> create_new(std::uint64_t)noexcept override{if(exists)return std::unexpected(j::Error::denied);exists=true;return {};}
    j::Result<std::size_t> size()const noexcept override{return data.size();}
    j::Result<std::size_t> append(std::span<const std::byte> a)noexcept override{try{data.insert(data.end(),a.begin(),a.end());return a.size();}catch(...){return std::unexpected(j::Error::allocation);}}
    j::Result<void> flush()noexcept override{if(!flush_ok)return std::unexpected(j::Error::io);return {};}
    j::Result<std::size_t> read(std::size_t off,std::span<std::byte> a)noexcept override{if(off>data.size()||a.size()>data.size()-off)return std::unexpected(j::Error::io);std::copy_n(data.begin()+off,a.size(),a.begin());return a.size();}
};
struct Device final:x::Device,v::ReadModel,k::ReadModel{
    Buffer bytes;
    p::Binding bound{};v::Binding verify_bound{};k::Identity backup_bound{};
    bool online=true,deny=false,final_corrupt=false;
    unsigned planned_sectors=1;
    unsigned calls{},fault_at{};Fault fault{};
    c::CancellationSource& cancel;Journal& journal;
    explicit Device(Buffer b,c::CancellationSource& s,Journal& j):bytes(std::move(b)),cancel(s),journal(j){}
    bool live(const p::Binding& b)const noexcept override{return online&&b==bound;}
    bool qualified(const v::Binding& b)const noexcept override{return online&&b==verify_bound;}
    bool qualified(const k::Identity& b,k::Kind kind)const noexcept override{return online&&b==backup_bound&&kind==k::Kind::pre_operation_full&&calls==0;}
    c::Result<std::size_t> read(const p::Binding&,std::uint32_t off,std::span<std::byte> out)noexcept override{std::copy_n(bytes.begin()+off,out.size(),out.begin());return out.size();}
    c::Result<std::size_t> read(const v::Binding&,std::uint32_t off,std::span<std::byte> out)noexcept override{std::copy_n(bytes.begin()+off,out.size(),out.begin());if(final_corrupt&&off==0x3f0000)out.back()^=std::byte{1};return out.size();}
    k::Result<std::size_t> read(const k::Identity&,std::uint32_t off,std::span<std::byte> out)noexcept override{std::copy_n(bytes.begin()+off,out.size(),out.begin());return out.size();}
    x::Command mutate(std::uint32_t off,std::span<const std::byte> data)noexcept{
        CHECK(online&&off>=0x10000&&off+data.size()<=0x10000+planned_sectors*4096);
        const auto intent_count=2u+2u*((off-0x10000)/4096u);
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
        std::copy(data.begin(),data.end(),bytes.begin()+off);return x::Command::acknowledged;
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
    k::Result<void> begin(std::uint64_t,std::size_t n)noexcept override{try{bytes.reserve(n);active=true;return {};}catch(...){return std::unexpected(k::Error::allocation);}}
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
    bool admitted=false,deny_initial=false;
    Clock* clock{};bool expire_command=false;unsigned receipt_calls{};
    Oracle(Device& d,Journal& j,Vault& v,const k::Receipt& b,c::CancellationToken t):dev(d),journal(j),vault(v),backup(b),token(t){}
    bool accept_live(const p::Binding& b)const noexcept override{return dev.live(b);}
    bool accept_boot_observation(const p::GuardReceipt&)const noexcept override{return false;}
    bool accept(const p::Receipt& r)const noexcept override{
        return admitted&&!dev.deny&&r.binding==bound&&r.verdict==p::Observation::yes&&journal.data.size()>=2*j::record_bytes&&journal.data[(journal.data.size()-j::record_bytes)+6]==std::byte{2}&&(r.step==p::no_step||journal.data.size()==(2u+2u*r.step)*j::record_bytes);
    }
    bool accept(const p::GuardReceipt& r)const noexcept override{
        if(r.binding!=bound||!dev.online)return false;
        if(r.kind==p::Guard::all_planned_steps_reconciled)return journal.data.size()==(r.step==p::no_step?1u+2u*bound.steps:3u+2u*r.step)*j::record_bytes;
        if(r.kind==p::Guard::strong_full_geometry_after_image_match)return journal.data.size()==(2u+2u*bound.steps)*j::record_bytes;
        return true;
    }
    bool live(const j::Binding& b)const noexcept override{return b==jb&&dev.online;}
    bool planned(const j::Binding& b,const j::Step& s)const noexcept override{return b==jb&&s.index<jb.steps&&s.offset==0x10000+s.index*4096&&s.length==4096;}
    bool readback(const j::Binding& b,const j::Step& s,const j::Digest& d)const noexcept override{
        const auto h=thermion::platform::sha256(std::span<const std::byte>(dev.bytes).subspan(s.offset,s.length),token);
        return b==jb&&h&&*h==d&&d==s.expected;
    }
    bool admit(const p::Binding& b,const x::PlanIdentity& q)const noexcept override{
        return admitted&&!deny_initial&&b==bound&&q.plan==id.plan&&q.before==id.before&&q.after==id.after&&backup.pre_operation_full()&&backup.digest()==b.backup&&k::recheck(backup,vault,token).has_value();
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
    bool accept(const v::Binding& b)const noexcept override{return b==vb&&dev.online&&journal.data.size()==(1u+2u*bound.steps)*j::record_bytes;}
};
void run(Fault fault,unsigned at,bool final_corrupt=false,bool deny=false,bool wrong_plan=false,bool flush=false,bool two=false,bool expire=false){
    Fixture f;auto initial=f.expected;initial[0x10000]=std::byte{0};if(two)initial[0x11000]=std::byte{0};
    auto src=c::CancellationSource::create();CHECK(src);const auto token=src->token();
    TableOracle md5;const p::PlanningFacts facts{p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,4096};
    const auto plan=m::make_plan(own(initial),own(f.payload),m::Variant::application_repair,facts,false,md5,token);CHECK(plan&&plan->blocks().size()==(two?2u:1u));
    const auto identity=x::identify(*plan,token);CHECK(identity);
    Journal journal;Device dev(initial,*src,journal);Vault vault;
    dev.planned_sectors=two?2u:1u;auto b=make_binding(dev.planned_sectors,2);b.before=identity->before;b.plan=identity->plan;
    dev.backup_bound={b.device,21,b.provider,b.generation,b.operation,m::geometry};
    const std::array range{k::Range{0,m::geometry}};const auto backup=k::capture({dev.backup_bound,1,k::Kind::pre_operation_full,range},dev,vault,token);CHECK(backup);b.backup=backup->digest();
    Oracle oracle(dev,journal,vault,*backup,token);oracle.jb={b.device,b.generation,b.operation,b.steps,b.plan,b.backup};
    auto writer=j::Writer::create(oracle.jb,journal,oracle,token);CHECK(writer);b.journal=(*writer)->head();
    if(wrong_plan)b.plan[0]^=std::byte{1};
    oracle.bound=b;dev.bound=b;oracle.id=*identity;oracle.admitted=true;oracle.deny_initial=deny;
    const v::Binding vb{b.device,b.generation,b.operation,99,m::geometry,100000,b.plan,b.before,identity->after,v::History::reconciled};
    oracle.vb=vb;dev.verify_bound=vb;dev.fault=fault;dev.fault_at=at;dev.final_corrupt=final_corrupt;journal.flush_ok=!flush;
    auto policy=p::ModelPolicy::create(b,oracle);CHECK(policy);
    c::Tick tick=0;for(auto event:{p::Event::import,p::Event::accept_staged,p::Event::select,p::Event::open_session,p::Event::review_plan,p::Event::approve_backup})CHECK(transition(**policy,b,event,tick,token));
    Clock clock;clock.tick=tick+1;oracle.clock=&clock;oracle.expire_command=expire;
    const auto r=x::execute(*plan,b,**policy,**writer,dev,oracle,vb,dev,oracle,clock,token);
    CHECK(r.commands==dev.calls);
    if(expire){CHECK(r.outcome==x::Outcome::recovery_required&&dev.calls==0&&(*policy)->storage()==p::Storage::none);return;}
    if(deny||wrong_plan||flush){CHECK(r.outcome==x::Outcome::blocked&&dev.calls==0);return;}
    if((fault==Fault::none||fault==Fault::retry)&&!final_corrupt){
        CHECK(r.outcome==x::Outcome::verified&&r.steps==dev.planned_sectors&&dev.bytes==f.expected&&(*policy)->storage()==p::Storage::flash_verified);
        CHECK(r.retries==(fault==Fault::retry?1u:0u)&&dev.calls==17*dev.planned_sectors+r.retries);
        const auto inspect=j::inspect(oracle.jb,journal,token);CHECK(inspect&&inspect->last==j::Phase::complete);
    }else{
        CHECK(r.outcome==x::Outcome::recovery_required&&(*policy)->state()==p::State::RECOVERY_REQUIRED&&(*policy)->storage()==p::Storage::none);
        if(fault==Fault::retry_twice)CHECK(r.retries==1&&dev.calls==at+1);
        else if(fault!=Fault::none)CHECK(r.retries==0&&dev.calls==at);
        const auto calls=dev.calls;const auto again=x::execute(*plan,b,**policy,**writer,dev,oracle,vb,dev,oracle,clock,token);CHECK(again.commands==0&&dev.calls==calls);
    }
    CHECK(std::equal(dev.bytes.begin()+0x10000+4096*dev.planned_sectors,dev.bytes.end(),initial.begin()+0x10000+4096*dev.planned_sectors));
}
int main(){
    run(Fault::none,0);run(Fault::none,0,false,false,false,false,true);run(Fault::retry,1);run(Fault::retry,17);run(Fault::retry_twice,1);run(Fault::retry_changed,1);
    unsigned faults=0;
    for(auto f:{Fault::uncertain,Fault::partial,Fault::ack_only,Fault::cancel,Fault::stale}){
        for(unsigned at:{1u,2u,17u}){run(f,at);++faults;}
    }
    for(unsigned at=3;at<17;++at){run(Fault::uncertain,at);++faults;}
    run(Fault::corrupt_journal,1);run(Fault::deny_receipt,1);run(Fault::none,0,true);
    run(Fault::none,0,false,true);run(Fault::none,0,false,false,true);run(Fault::none,0,false,false,false,true);
    run(Fault::none,0,false,false,false,false,false,true);
    std::cout<<"P04_08_EXECUTOR_PASS fault_boundaries="<<faults<<" retry_cases=4 preflight_denials=3 final_deadline_denial=1\n";
}
