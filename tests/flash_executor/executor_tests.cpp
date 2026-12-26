#include "../verification_harness/executor_fixture.hpp"
void run(Fault fault,unsigned at,bool final_corrupt=false,bool deny=false,bool wrong_plan=false,bool flush=false,bool two=false,bool expire=false,ReadFault read_fault=ReadFault::none,unsigned read_at_commands=0){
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
    dev.read_fault=read_fault;dev.read_fault_at_commands=read_at_commands;
    auto policy=p::ModelPolicy::create(b,oracle);CHECK(policy);
    c::Tick tick=0;for(auto event:{p::Event::import,p::Event::accept_staged,p::Event::select,p::Event::open_session,p::Event::review_plan,p::Event::approve_backup})CHECK(transition(**policy,b,event,tick,token));
    Clock clock;clock.tick=tick+1;oracle.clock=&clock;oracle.expire_command=expire;
    const auto r=x::execute(*plan,b,**policy,**writer,dev,oracle,vb,dev,oracle,clock,token);
    CHECK(r.commands==dev.calls);
    if(read_fault!=ReadFault::none){
        CHECK(dev.read_fault_seen&&dev.calls==read_at_commands&&r.retries==0&&r.steps==0);
        CHECK((*policy)->storage()==p::Storage::none);
        if(read_at_commands==0){CHECK(r.outcome==x::Outcome::blocked&&(*policy)->state()==p::State::BLOCKED&&dev.bytes==initial);}
        else{CHECK(r.outcome==x::Outcome::recovery_required&&(*policy)->state()==p::State::RECOVERY_REQUIRED);}
        const auto calls=dev.calls;const auto again=x::execute(*plan,b,**policy,**writer,dev,oracle,vb,dev,oracle,clock,token);
        CHECK(again.commands==0&&dev.calls==calls);
        CHECK(std::equal(dev.bytes.begin()+0x11000,dev.bytes.end(),initial.begin()+0x11000));
        return;
    }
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
    unsigned read_denials=0;
    for(auto fault:{ReadFault::ack_only,ReadFault::omit_last}){
        for(unsigned at:{0u,1u,2u}){
            run(Fault::none,0,false,false,false,false,false,false,fault,at);++read_denials;
        }
    }
    std::cout<<"P04_08_EXECUTOR_PASS fault_boundaries="<<faults<<" retry_cases=4 preflight_denials=3 final_deadline_denial=1 read_false_ack_denials="<<read_denials<<"\n";
}
