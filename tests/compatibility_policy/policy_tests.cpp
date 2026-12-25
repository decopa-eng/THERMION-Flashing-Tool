#include <thermion/policy/permit.hpp>
#include <cstdlib>
#include <iostream>
#include <type_traits>
using namespace thermion;
using namespace thermion::policy;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const Result<T>& x,Error e){CHECK(!x&&x.error()==e);}
static_assert(!std::is_default_constructible_v<ModelPolicy::Permit>);
static_assert(!std::is_copy_constructible_v<ModelPolicy::Permit>);
static_assert(!std::is_default_constructible_v<ModelPolicy::BootPermit>);
static_assert(!std::is_copy_constructible_v<ModelPolicy::BootPermit>);
class Oracle final:public ModelVerifier{
public:
    bool enabled=true, revoke_during_receipt=false;
    mutable bool live_ok=true;
    std::uint64_t min_generation=0;
    bool observation_ok=true;
    bool accept_boot_observation(const GuardReceipt& r)const noexcept override{return observation_ok&&r.binding.generation>=min_generation;}
    bool accept_live(const Binding& b)const noexcept override{return live_ok&&b.generation>=min_generation;}
    bool accept(const Receipt& r)const noexcept override{if(revoke_during_receipt)live_ok=false;return enabled&&r.serial==100+static_cast<unsigned>(r.kind);}
    bool accept(const GuardReceipt& r)const noexcept override{return enabled&&r.serial==1000+static_cast<unsigned>(r.kind);}
};
Binding binding(std::uint32_t steps=2){
    Binding b{};b.device=1;b.generation=2;b.provider=3;b.operation=4;b.geometry=0x400000;b.steps=steps;
    b.qualification={21,21,41,41,5,0x400000,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,Observation::yes,100};
    b.package[0]=std::byte{1};b.plan[0]=std::byte{2};b.before[0]=std::byte{3};b.backup[0]=std::byte{4};b.journal[0]=std::byte{5};return b;
}
Receipts receipts(Binding b,std::uint32_t step=0){
    constexpr std::array<Source,14> sources{Source::package,Source::planner,Source::session,Source::policy,
        Source::policy,Source::consent,Source::backup,Source::planner,Source::consent,Source::journal,
        Source::provider,Source::verification,Source::cancellation,Source::policy};
    Receipts rs{};for(std::size_t i=0;i<rs.size();++i)rs[i]={static_cast<Prerequisite>(i),sources[i],Observation::yes,b,100+i,100,(i==9||i==11)?step:no_step};
    return rs;
}
GuardReceipt proof(Binding b,Guard g,State from,Event event,std::uint32_t step=no_step){return {g,Observation::yes,b,1000+static_cast<unsigned>(g),100,from,event,step};}
void step(ModelPolicy& m,Binding b,Event e,const core::CancellationToken& c,core::Tick now=1){
    const auto* x=find_edge(m.state(),e);CHECK(x);CHECK(m.advance(e,proof(b,x->guard,m.state(),e),now,c));CHECK(m.state()==x->to);
}
std::unique_ptr<ModelPolicy> backup(Binding b,Oracle& v,const core::CancellationToken& c){
    auto m=ModelPolicy::create(b,v);CHECK(m);
    for(auto e:{Event::import,Event::accept_staged,Event::select,Event::open_session,Event::review_plan,Event::approve_backup})step(**m,b,e,c);
    CHECK((*m)->state()==State::BACKUP);return std::move(*m);
}
void masks(Oracle& v,const core::CancellationToken& c){
    const auto b=binding();unsigned accepted=0;
    for(unsigned mask=0;mask<(1u<<14);++mask){
        auto m=backup(b,v,c);auto rs=receipts(b);
        for(unsigned i=0;i<14;++i)if((mask&(1u<<i))==0)rs[i].verdict=Observation::no;
        auto p=m->arm(rs,1,c);CHECK(p.has_value()==(mask==16383));if(p)++accepted;
    }
    CHECK(accepted==1);
    for(unsigned i=0;i<14;++i){
        auto rs=receipts(b);auto m=backup(b,v,c);rs[i].verdict=Observation::unknown;reject(m->arm(rs,1,c),Error::evidence);
        rs=receipts(b);rs[i].binding.generation++;reject(m->arm(rs,1,c),Error::evidence);
        rs=receipts(b);rs[i].expires=1;reject(m->arm(rs,1,c),Error::expired);
        rs=receipts(b);rs[i].serial=0;reject(m->arm(rs,1,c),Error::evidence);
        rs=receipts(b);rs[i].kind=Prerequisite::count;reject(m->arm(rs,1,c),Error::evidence);
    }
    std::cout<<"POLICY_MASKS 16384 allowed=1\n";
}
void graph(){
    unsigned count=0;
    for(unsigned s=0;s<static_cast<unsigned>(State::count);++s)for(unsigned e=0;e<static_cast<unsigned>(Event::count);++e){
        const auto state=static_cast<State>(s);const auto event=static_cast<Event>(e);
        const Edge* expected=nullptr;for(const auto& x:edges())if(x.from==state&&x.event==event){CHECK(!expected);expected=&x;}
        CHECK(find_edge(state,event)==expected);if(expected)++count;
    }
    CHECK(count==45&&edges().size()==45);CHECK(!find_edge(State::count,Event::count));
    std::cout<<"POLICY_GRAPH 546 pairs 45 edges\n";
}
void positive(Oracle& v,const core::CancellationToken& c){
    const auto b=binding();const auto rs=receipts(b);auto m=backup(b,v,c);auto p=m->arm(rs,2,c);CHECK(p);
    reject(m->advance(Event::execute,proof(b,Guard::live_bound_permit_and_nonempty_write_set,State::ARMED,Event::execute),2,c),Error::wrong_state);
    CHECK(m->execute(*p,rs,3,c));CHECK(m->dispatch(*p,rs,0,4,c));
    reject(m->advance(Event::writes_finished,proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished),4,c),Error::unreconciled);
    CHECK(m->reconcile(proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished,0),0,5,c));
    CHECK(m->dispatch(*p,receipts(b,1),1,6,c));CHECK(m->reconcile(proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished,1),1,7,c));
    step(*m,b,Event::writes_finished,c,8);step(*m,b,Event::full_match,c,9);CHECK(m->storage()==Storage::flash_verified);
    step(*m,b,Event::request_boot,c,10);
    auto boot=m->issue_boot(proof(b,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset),11,c);CHECK(boot);
    reject(m->issue_boot(proof(b,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset),11,c),Error::wrong_state);
    CHECK(m->reset(*boot,proof(b,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset),12,c));
    reject(m->reset(*boot,proof(b,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset),12,c),Error::wrong_state);
    auto fresh=b;fresh.generation++;v.min_generation=fresh.generation;v.live_ok=false;
    step(*m,fresh,Event::observed_expected_boot,c,13);CHECK(m->boot_observed());
    step(*m,fresh,Event::finish,c,14);CHECK(m->storage()==Storage::flash_verified);v.min_generation=0;v.live_ok=true;
    const auto z=binding(0);auto zero=backup(z,v,c);
    reject(zero->arm(receipts(z),1,c),Error::wrong_state);
    step(*zero,z,Event::already_matches,c);CHECK(zero->storage()==Storage::no_write_verified);
    step(*zero,z,Event::finish,c);CHECK(!zero->boot_observed());
}
void negative(Oracle& v,const core::CancellationToken& c){
    const auto b=binding();auto rs=receipts(b);
    auto m=backup(b,v,c);v.enabled=false;reject(m->arm(rs,1,c),Error::evidence);v.enabled=true;
    auto wrong=rs;wrong[1].source=Source::backup;reject(m->arm(wrong,1,c),Error::evidence);
    wrong=rs;wrong[1].serial=wrong[0].serial;reject(m->arm(wrong,1,c),Error::evidence);
    auto p=m->arm(rs,2,c);CHECK(p);auto foreign=backup(b,v,c);auto q=foreign->arm(rs,2,c);CHECK(q);
    reject(m->execute(*q,rs,2,c),Error::stale);CHECK(m->state()==State::BLOCKED);
    auto moved=std::move(*q);reject(foreign->execute(*q,rs,2,c),Error::stale);
    (void)moved;
    auto stale=backup(b,v,c);auto s=stale->arm(rs,2,c);CHECK(s);reject(stale->execute(*s,rs,100,c),Error::expired);
    auto regression=backup(b,v,c);auto r=regression->arm(rs,5,c);CHECK(r);reject(regression->execute(*r,rs,4,c),Error::regression);
    auto bad=backup(b,v,c);auto bp=bad->arm(rs,2,c);CHECK(bp);CHECK(bad->execute(*bp,rs,2,c));
    CHECK(bad->dispatch(*bp,rs,0,3,c));reject(bad->dispatch(*bp,rs,1,3,c),Error::unreconciled);
    CHECK(bad->state()==State::RECOVERY_REQUIRED);
    step(*bad,b,Event::start_new_recovery,c,4);reject(bad->arm(rs,4,c),Error::retired);
    auto changed=backup(b,v,c);auto cp=changed->arm(rs,2,c);CHECK(cp);CHECK(changed->execute(*cp,rs,2,c));
    wrong=rs;wrong[0].binding.plan[1]=std::byte{1};reject(changed->dispatch(*cp,wrong,0,3,c),Error::evidence);
    CHECK(changed->state()==State::RECOVERY_REQUIRED);
    auto cancelled=backup(b,v,c);auto pp=cancelled->arm(rs,2,c);CHECK(pp);
    auto source=core::CancellationSource::create();CHECK(source&&source->request_cancel());
    reject(cancelled->execute(*pp,rs,2,source->token()),Error::cancelled);
    auto replay=backup(b,v,c);auto rp=replay->arm(rs,2,c);CHECK(rp);CHECK(replay->execute(*rp,rs,2,c));
    CHECK(replay->dispatch(*rp,rs,0,3,c));CHECK(replay->reconcile(proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished,0),0,4,c));
    reject(replay->dispatch(*rp,rs,1,5,c),Error::evidence);CHECK(replay->state()==State::RECOVERY_REQUIRED);
    auto wrong_guard=backup(b,v,c);
    reject(wrong_guard->advance(Event::arm,proof(b,Guard::all_14_permit_prerequisites_and_nonempty_write_set,State::BACKUP,Event::arm),2,c),Error::wrong_state);
    auto clean=binding(0);auto z=backup(clean,v,c);
    auto proof_wrong=proof(clean,Guard::durable_snapshot_full_readback_matches_zero_write_plan,State::PLAN_REVIEW,Event::already_matches);
    reject(z->advance(Event::already_matches,proof_wrong,2,c),Error::evidence);
    proof_wrong.from=State::BACKUP;proof_wrong.event=Event::finish;
    reject(z->advance(Event::already_matches,proof_wrong,2,c),Error::evidence);
    step(*z,clean,Event::already_matches,c,2);step(*z,clean,Event::request_boot,c,3);
    auto br=proof(clean,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset);br.expires=5;
    auto bt=z->issue_boot(br,3,c);CHECK(bt);CHECK(z->reset(*bt,br,4,c));
    auto next=clean;next.generation++;
    reject(z->advance(Event::observed_expected_boot,proof(next,Guard::bounded_new_generation_expected_identity,State::BOOT_OBSERVING,Event::observed_expected_boot),5,c),Error::expired);
    CHECK(z->state()==State::RECOVERY_REQUIRED&&z->storage()==Storage::no_write_verified);
    auto invalid=b;invalid.device=0;reject(ModelPolicy::create(invalid,v),Error::invalid);
    auto no=backup(b,v,c);reject(no->advance(Event::already_matches,proof(b,Guard::durable_snapshot_full_readback_matches_zero_write_plan,State::BACKUP,Event::already_matches),2,c),Error::invalid);
}
void qualification_tests(Oracle& v,const core::CancellationToken& c){
    const auto b=binding();
    constexpr std::array fields{&Qualification::normal_rom,&Qualification::secure_boot_disabled,
        &Qualification::encryption_disabled,&Qualification::download_enabled,&Qualification::full_readback,
        &Qualification::exact_erase_footprint,&Qualification::full_block_rewrite,&Qualification::header_preserved,
        &Qualification::heater_isolated,&Qualification::isolation_witness,&Qualification::lease_live,&Qualification::consent_live};
    unsigned denied=0;
    for(auto field:fields)for(auto verdict:{Observation::unknown,Observation::no,static_cast<Observation>(255)}){
        auto wrong=b;wrong.qualification.*field=verdict;reject(ModelPolicy::create(wrong,v),Error::invalid);++denied;
    }
    for(unsigned k=0;k<6;++k){
        auto wrong=b;
        switch(k){case 0:++wrong.qualification.observed_board;break;case 1:++wrong.qualification.observed_profile;break;
          case 2:wrong.qualification.chip=9;break;case 3:wrong.qualification.observed_geometry=0x800000;break;
          case 4:wrong.qualification.expected_board=0;break;default:wrong.qualification.expires=0;break;}
        reject(ModelPolicy::create(wrong,v),Error::invalid);++denied;
    }
    for(unsigned k=0;k<14;++k){
        auto m=backup(b,v,c);auto rs=receipts(b);auto p=m->arm(rs,2,c);CHECK(p);
        CHECK(m->execute(*p,rs,3,c));rs[k].verdict=Observation::unknown;
        reject(m->dispatch(*p,rs,0,4,c),Error::evidence);CHECK(m->state()==State::RECOVERY_REQUIRED);
    }
    {
        auto m=backup(b,v,c);auto rs=receipts(b);auto p=m->arm(rs,2,c);CHECK(p);v.live_ok=false;
        reject(m->execute(*p,rs,3,c),Error::evidence);CHECK(m->state()==State::BLOCKED);v.live_ok=true;
    }
    {
        auto m=backup(b,v,c);auto rs=receipts(b);auto p=m->arm(rs,2,c);CHECK(p);CHECK(m->execute(*p,rs,3,c));
        CHECK(m->dispatch(*p,rs,0,4,c));v.live_ok=false;
        reject(m->reconcile(proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished,0),0,5,c),Error::evidence);
        CHECK(m->state()==State::RECOVERY_REQUIRED&&m->completed_steps()==0);v.live_ok=true;
    }
    {
        auto source=core::CancellationSource::create();CHECK(source);
        auto m=backup(b,v,source->token());auto rs=receipts(b);auto p=m->arm(rs,2,c);CHECK(p);
        CHECK(source->request_cancel());reject(m->execute(*p,rs,3,c),Error::cancelled);CHECK(m->state()==State::BLOCKED);
    }
    {
        auto m=backup(b,v,c);auto rs=receipts(b);rs[0].expires=5;auto p=m->arm(rs,2,c);CHECK(p);
        CHECK(m->execute(*p,rs,3,c));CHECK(m->dispatch(*p,rs,0,4,c));
        reject(m->reconcile(proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished,0),0,5,c),Error::expired);
        CHECK(m->state()==State::RECOVERY_REQUIRED);
    }
    {
        auto m=backup(b,v,c);auto rs=receipts(b);auto p=m->arm(rs,2,c);CHECK(p);
        v.revoke_during_receipt=true;
        reject(m->execute(*p,rs,3,c),Error::evidence);CHECK(m->state()==State::BLOCKED);
        v.revoke_during_receipt=false;v.live_ok=true;
    }
    {
        auto m=backup(b,v,c);auto rs=receipts(b);auto p=m->arm(rs,2,c);CHECK(p);CHECK(m->execute(*p,rs,3,c));
        rs[9].expires=5;CHECK(m->dispatch(*p,rs,0,4,c));
        reject(m->reconcile(proof(b,Guard::all_planned_steps_reconciled,State::WRITING,Event::writes_finished,0),0,5,c),Error::expired);
        CHECK(m->state()==State::RECOVERY_REQUIRED);
    }
    {
        const auto z=binding(0);auto m=backup(z,v,c);step(*m,z,Event::already_matches,c,2);step(*m,z,Event::request_boot,c,3);
        auto r=proof(z,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset);
        auto p=m->issue_boot(r,4,c);CHECK(p);CHECK(m->reset(*p,r,5,c));
        reject(m->advance(Event::observed_expected_boot,proof(z,Guard::bounded_new_generation_expected_identity,State::BOOT_OBSERVING,Event::observed_expected_boot),6,c),Error::evidence);
        CHECK(m->state()==State::RECOVERY_REQUIRED&&!m->boot_observed()&&m->storage()==Storage::no_write_verified);
    }
    {
        const auto z=binding(0);auto m=backup(z,v,c);step(*m,z,Event::already_matches,c,2);step(*m,z,Event::request_boot,c,3);
        auto r=proof(z,Guard::separate_live_single_use_boot_permit,State::BOOT_REVIEW,Event::approved_reset);
        auto p=m->issue_boot(r,4,c);CHECK(p);CHECK(m->reset(*p,r,5,c));
        auto fresh=z;++fresh.generation;v.observation_ok=false;
        reject(m->advance(Event::observed_expected_boot,proof(fresh,Guard::bounded_new_generation_expected_identity,State::BOOT_OBSERVING,Event::observed_expected_boot),6,c),Error::evidence);
        CHECK(m->state()==State::RECOVERY_REQUIRED&&!m->boot_observed());v.observation_ok=true;
    }
    std::cout<<"P04_04_QUALIFICATION_PASS invalid_snapshots="<<denied<<" revoked_prerequisites=14 original_token=1\n";
}
int main(){
    auto source=core::CancellationSource::create();CHECK(source);const auto c=source->token();Oracle v;
    graph();masks(v,c);positive(v,c);negative(v,c);qualification_tests(v,c);std::cout<<"P02_05_POLICY_PASS\n";
}
