#include <thermion/planner/planner.hpp>
#include <thermion/policy/permit.hpp>
#include <thermion/simulation/simulator.hpp>
#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace p=thermion::policy;
namespace m=thermion::planner;
namespace s=thermion::simulation;
namespace c=thermion::core;
namespace i=thermion::image;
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
p::Binding binding(std::uint32_t steps,std::uint64_t gen){
    p::Binding b{};b.device=71;b.generation=gen;b.provider=81;b.operation=91;b.geometry=m::geometry;b.steps=steps;
    b.qualification={21,21,41,41,5,0x400000,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,100000};
    // Synthetic identifiers only, not cryptographic digests or real trust.
    b.package[0]=std::byte{1};b.plan[0]=std::byte{2};b.before[0]=std::byte{3};b.backup[0]=std::byte{4};b.journal[0]=std::byte{5};return b;
}
class Evidence final:public p::ModelVerifier{
public:
    explicit Evidence(p::Binding b):bound(b){}
    const p::Binding bound;
    bool snapshot_ok{},before_ok{},reconciled{},whole_ok{},live{true};
    std::uint32_t current{};
    bool accept_live(const p::Binding& b)const noexcept override{return live&&b==bound;}
    bool accept_boot_observation(const p::GuardReceipt&)const noexcept override{return false;}
    bool accept(const p::Receipt& r)const noexcept override{
        if(!live||!snapshot_ok||r.binding!=bound)return false;
        if(r.kind==p::Prerequisite::current_before_image_matches||r.kind==p::Prerequisite::journal_intent_durable)
            return before_ok&&r.step==current;
        return true;
    }
    bool accept(const p::GuardReceipt& r)const noexcept override{
        if(r.binding!=bound||!live)return false;
        if(r.kind==p::Guard::strong_full_geometry_after_image_match||
           r.kind==p::Guard::durable_snapshot_full_readback_matches_zero_write_plan)return whole_ok&&snapshot_ok;
        if(r.kind==p::Guard::all_planned_steps_reconciled)
            return r.step==p::no_step?current==bound.steps:reconciled&&r.step==current;
        return true;
    }
};
p::Receipts receipts(const p::Binding& b,std::uint32_t step){
    constexpr std::array<p::Source,14> sources{p::Source::package,p::Source::planner,p::Source::session,p::Source::policy,
        p::Source::policy,p::Source::consent,p::Source::backup,p::Source::planner,p::Source::consent,p::Source::journal,
        p::Source::provider,p::Source::verification,p::Source::cancellation,p::Source::policy};
    p::Receipts rs{};for(std::size_t j=0;j<rs.size();++j)
        rs[j]={static_cast<p::Prerequisite>(j),sources[j],p::Observation::yes,b,100+j,100000,(j==9||j==11)?step:p::no_step};
    return rs;
}
p::GuardReceipt proof(const p::Binding& b,p::Guard g,p::State from,p::Event event,std::uint32_t step=p::no_step){
    return {g,p::Observation::yes,b,1000+static_cast<unsigned>(g),100000,from,event,step};
}
bool transition(p::ModelPolicy& model,const p::Binding& b,p::Event event,c::Tick& tick,const c::CancellationToken& token){
    const auto* e=p::find_edge(model.state(),event);CHECK(e);
    return model.advance(event,proof(b,e->guard,model.state(),event),++tick,token).has_value();
}
enum class Scenario{full,zero,zero_corrupt,single,false_erase,partial_erase,partial_write,false_write,bad_reconcile,late_corruption,cancel,stale};
void exercise(Scenario scenario){
    Fixture fixture;Buffer initial=fixture.expected;
    const bool full=scenario==Scenario::full;
    const bool app=scenario==Scenario::partial_write||scenario==Scenario::false_write;
    if(full){
        std::fill_n(initial.begin(),21648,std::byte{0});std::fill_n(initial.begin()+0x8000,3072,std::byte{0});
        std::fill_n(initial.begin()+0x9000,28672,std::byte{0});std::fill_n(initial.begin()+0x10000,1318176,std::byte{0});
    }else if(scenario!=Scenario::zero&&scenario!=Scenario::zero_corrupt){
        if(app)initial[0x10000]=std::byte{0};
        else std::fill_n(initial.begin()+0x9000,4096,std::byte{0});
    }
    std::array<s::Scheduled,1> schedule{};std::size_t faults=0;
    switch(scenario){
    case Scenario::zero_corrupt:schedule[0]={65,s::Fault::corrupt_read,0};faults=1;break;
    case Scenario::false_erase:schedule[0]={66,s::Fault::ack_without_effect,0};faults=1;break;
    case Scenario::partial_erase:schedule[0]={66,s::Fault::partial_disconnect,123};faults=1;break;
    case Scenario::partial_write:schedule[0]={67,s::Fault::partial_disconnect,37};faults=1;break;
    case Scenario::false_write:schedule[0]={67,s::Fault::ack_without_effect,0};faults=1;break;
    case Scenario::bad_reconcile:schedule[0]={67,s::Fault::corrupt_read,0};faults=1;break;
    default:break;
    }
    auto source=c::CancellationSource::create();CHECK(source);const auto token=source->token();
    auto flash=s::Flash::create({71,m::geometry,4096,256,256},initial,std::span<const s::Scheduled>(schedule).first(faults));CHECK(flash);
    auto session=(*flash)->connect();CHECK(session);
    Buffer snapshot(m::geometry);
    for(std::uint32_t off=0;off<m::geometry;off+=65536)
        CHECK((*flash)->read(*session,off,std::span<std::byte>(snapshot).subspan(off,65536),token));
    CHECK(snapshot==initial&&(*flash)->attempts()==64);
    TableOracle digest;
    const p::PlanningFacts facts{p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,4096};
    auto plan=m::make_plan(own(snapshot),own(fixture.payload),m::Variant::factory,facts,full,digest,token);CHECK(plan);
    const auto count=plan->summary().blocks;
    CHECK(count==(full?336u:(scenario==Scenario::zero||scenario==Scenario::zero_corrupt)?0u:1u));
    const auto bound=binding(static_cast<std::uint32_t>(count),session->generation());
    Evidence evidence(bound);evidence.snapshot_ok=snapshot==initial;
    auto model=p::ModelPolicy::create(bound,evidence);CHECK(model);auto& state=**model;
    c::Tick tick=0;
    for(auto event:{p::Event::import,p::Event::accept_staged,p::Event::select,p::Event::open_session,p::Event::review_plan,p::Event::approve_backup})
        CHECK(transition(state,bound,event,tick,token));
    Buffer observed(4096),desired(4096),old(4096);
    auto verify_all=[&](){
        Buffer actual(65536),expected(65536);
        for(std::uint32_t off=0;off<m::geometry;off+=65536){
            if(!(*flash)->read(*session,off,actual,token)||!plan->expected_after(off,expected)||
               actual!=expected||!std::equal(actual.begin(),actual.end(),fixture.expected.begin()+off))return false;
        }
        return true;
    };
    if(count==0){
        const auto attempts=(*flash)->attempts();evidence.whole_ok=verify_all();
        if(scenario==Scenario::zero_corrupt){
            CHECK(!evidence.whole_ok&&!transition(state,bound,p::Event::already_matches,tick,token));
            state.revoke();CHECK(state.state()==p::State::BLOCKED&&state.storage()==p::Storage::none);
            CHECK((*flash)->attempts()==attempts+1);return;
        }
        CHECK(evidence.whole_ok&&transition(state,bound,p::Event::already_matches,tick,token));
        CHECK(state.storage()==p::Storage::no_write_verified&&(*flash)->attempts()==attempts+64);
        CHECK(transition(state,bound,p::Event::finish,tick,token)&&!state.boot_observed());return;
    }
    // Fake journal-intent only. First before-state comparison precedes arm.
    const auto first=plan->blocks().front();
    CHECK(plan->before(first.offset,old));CHECK((*flash)->read(*session,first.offset,observed,token));
    evidence.before_ok=observed==old;CHECK(evidence.before_ok);
    auto permit=state.arm(receipts(bound,0),++tick,token);CHECK(permit);
    if(scenario==Scenario::cancel){
        CHECK(source->request_cancel());CHECK(!state.execute(*permit,receipts(bound,0),++tick,token));
        CHECK(state.state()==p::State::BLOCKED&&(*flash)->attempts()==65);return;
    }
    if(scenario==Scenario::stale){
        (*flash)->disconnect();auto fresh=(*flash)->connect();CHECK(fresh&&fresh->generation()!=session->generation());
        evidence.live=false;CHECK(!state.execute(*permit,receipts(bound,0),++tick,token));
        CHECK(state.state()==p::State::BLOCKED&&(*flash)->attempts()==65);return;
    }
    CHECK(state.execute(*permit,receipts(bound,0),++tick,token));
    bool failed=false;
    for(std::uint32_t index=0;index<bound.steps;++index){
        const auto block=plan->blocks()[index];CHECK(block.bytes==4096);evidence.current=index;evidence.reconciled=false;
        CHECK(plan->before(block.offset,old)&&plan->expected_after(block.offset,desired));
        if(index!=0)CHECK((*flash)->read(*session,block.offset,observed,token));
        evidence.before_ok=observed==old;CHECK(evidence.before_ok);
        CHECK(state.dispatch(*permit,receipts(bound,index),index,++tick,token));
        if(!(*flash)->erase(*session,block.offset,block.bytes,token)){failed=true;state.revoke();break;}
        for(std::uint32_t pos=0;pos<block.bytes;pos+=256){
            const auto page=std::span<const std::byte>(desired).subspan(pos,256);
            if(std::all_of(page.begin(),page.end(),[](auto x){return x==std::byte{255};}))continue;
            if(!(*flash)->write(*session,block.offset+pos,page,token)){failed=true;state.revoke();break;}
        }
        if(failed)break;
        evidence.reconciled=(*flash)->read(*session,block.offset,observed,token).has_value()&&observed==desired;
        const auto ok=state.reconcile(proof(bound,p::Guard::all_planned_steps_reconciled,p::State::WRITING,p::Event::writes_finished,index),index,++tick,token);
        if(!ok){failed=true;break;}
        evidence.current=index+1;
    }
    const bool expected_failure=scenario==Scenario::false_erase||scenario==Scenario::partial_erase||
        scenario==Scenario::partial_write||scenario==Scenario::false_write||scenario==Scenario::bad_reconcile;
    CHECK(failed==expected_failure);
    if(failed){
        CHECK(state.state()==p::State::RECOVERY_REQUIRED&&state.storage()==p::Storage::none);
        const auto attempts=(*flash)->attempts();
        CHECK(!state.dispatch(*permit,receipts(bound,0),0,++tick,token)&&(*flash)->attempts()==attempts);
        // Observation-only forensic model: compare actual post-fault storage to an
        // independently constructed result; never rearm or resume this operation.
        auto after=initial;
        if(scenario==Scenario::partial_erase)std::fill_n(after.begin()+0x9000,123,std::byte{255});
        if(scenario==Scenario::partial_write){
            std::fill_n(after.begin()+0x10000,4096,std::byte{255});
            std::fill_n(after.begin()+0x10000,37,std::byte{0x55});
        }
        if(scenario==Scenario::false_write){
            std::fill_n(after.begin()+0x10000,4096,std::byte{0x55});
            std::fill_n(after.begin()+0x10000,256,std::byte{255});
        }
        if(scenario==Scenario::bad_reconcile)after=fixture.expected;
        if(scenario==Scenario::partial_erase||scenario==Scenario::partial_write){
            auto fresh=(*flash)->connect();CHECK(fresh&&fresh->generation()!=session->generation());session=*fresh;
        }
        Buffer actual(65536);
        for(std::uint32_t off=0;off<m::geometry;off+=65536){
            CHECK((*flash)->read(*session,off,actual,token));
            CHECK(std::equal(actual.begin(),actual.end(),after.begin()+off));
        }
        CHECK(state.state()==p::State::RECOVERY_REQUIRED&&state.storage()==p::Storage::none);
        return;
    }
    CHECK(transition(state,bound,p::Event::writes_finished,tick,token));
    if(scenario==Scenario::late_corruption){
        // Deliberately inject a synthetic out-of-plan alteration, not a planner command.
        const std::array data{std::byte{0}};
        CHECK((*flash)->write(*session,0x3ff000,data,token));
    }
    evidence.whole_ok=verify_all();
    if(scenario==Scenario::late_corruption){
        CHECK(!evidence.whole_ok&&!transition(state,bound,p::Event::full_match,tick,token));
        state.revoke();CHECK(state.state()==p::State::RECOVERY_REQUIRED&&state.storage()==p::Storage::none);return;
    }
    CHECK(evidence.whole_ok&&transition(state,bound,p::Event::full_match,tick,token));
    CHECK(state.storage()==p::Storage::flash_verified&&transition(state,bound,p::Event::skip_boot,tick,token)&&!state.boot_observed());
}
int main(){
    constexpr std::array scenarios{Scenario::full,Scenario::zero,Scenario::zero_corrupt,Scenario::single,Scenario::false_erase,
        Scenario::partial_erase,Scenario::partial_write,Scenario::false_write,Scenario::bad_reconcile,
        Scenario::late_corruption,Scenario::cancel,Scenario::stale};
    for(auto scenario:scenarios)exercise(scenario);
    std::cout<<"P02_06_INTEGRATION_PASS scenarios=12 full_geometry=4194304 factory_blocks=336\n";
}
