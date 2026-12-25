#include <thermion/workflow/workflow.hpp>
#include <algorithm>
namespace thermion::workflow {
namespace {
bool nonzero(const policy::Digest& d)noexcept{return std::any_of(d.begin(),d.end(),[](auto b){return b!=std::byte{};});}
Status storage(const policy::ModelPolicy& m)noexcept{
    switch(m.storage()){
    case policy::Storage::flash_verified:return Status::flash_verified;
    case policy::Storage::no_write_verified:return Status::no_write_verified;
    default:return Status::blocked;
    }
}
bool backup_bound(const backup::Receipt& receipt,const policy::Binding& b)noexcept{
    const auto& i=receipt.identity();
    return i.device==b.device&&i.board==b.qualification.observed_board&&i.provider==b.provider&&
        i.generation==b.generation&&i.operation==b.operation&&i.capacity==b.geometry&&receipt.digest()==b.backup;
}
bool prior_ok(const Request& r,Evidence& e,const core::CancellationToken& t,const executor::PlanIdentity& id)noexcept{
    if(r.mode==Mode::factory)return r.prior==Prior{}&&!r.original&&!r.original_store&&r.fresh->pre_operation_full();
    if(r.mode!=Mode::recovery_factory&&r.mode!=Mode::rollback)return false;
    const auto& b=r.binding;const auto& p=r.prior;
    if(!r.original||!r.original_store||r.fresh->kind()!=backup::Kind::partial_recovery_full||
       p.device!=b.device||p.generation==0||p.generation>=b.generation||p.operation==0||p.operation==b.operation||
       !nonzero(p.original_backup)||!nonzero(p.journal)||!e.prior_retired(p))return false;
    const auto& old=*r.original;const auto& oi=old.identity();
    if(!old.pre_operation_full()||old.digest()!=p.original_backup||old.record()==r.fresh->record()||
       oi.device!=p.device||oi.board!=b.qualification.observed_board||oi.generation>p.generation||oi.capacity!=b.geometry)return false;
    // Original recovery copy must still exist and be exactly readable.
    const auto snapshot=backup::load_full(old,*r.original_store,t);if(!snapshot)return false;
    if(r.mode==Mode::rollback){
        const auto digest=platform::sha256(snapshot->view(),t);
        // Conservative rollback: exact whole old image must be achievable
        // through the existing factory-role plan; otherwise deny, not widen.
        if(!digest||*digest!=id.after)return false;
    }
    return !t.cancelled();
}
}
Result run(const Request& input,const planner::Plan& plan,policy::ModelPolicy& model,ModelRun& runner,Evidence& e,
    verification::ReadModel& reader,const verification::EvidenceModel& ve,const core::Clock& clock,const core::CancellationToken& token)noexcept{
    const auto r=input;const auto& b=r.binding;Result out{};
    if(model.state()!=policy::State::IDLE||!model.bound_to(b))return out;
    const auto fail=[&]()noexcept{
        model.revoke();out.storage=storage(model);
        out.recovery_required=model.state()==policy::State::RECOVERY_REQUIRED||out.commands!=0;
        if(out.recovery_required&&out.storage==Status::blocked)out.storage=Status::recovery_required;
        return out;
    };
    core::ClockCursor cursor(0);
    const auto now=[&]()->core::Result<core::Tick>{
        if(token.cancelled())return std::unexpected(core::Error::cancelled);
        const auto t=cursor.sample(clock);
        if(!t||*t>=r.consent.expires||*t>=b.qualification.expires||*t>=r.verification.expires||token.cancelled())return std::unexpected(core::Error::cancelled);
        return t;
    };
    const auto transition=[&](policy::Event event){
        const auto proof=e.guard(b,model.state(),event);const auto tick=now();
        return tick&&model.advance(event,proof,*tick,token).has_value();
    };
    const auto id=executor::identify(plan,token);
    if(!id||!plan.valid()||plan.variant()!=planner::Variant::factory||b.steps!=plan.blocks().size()||
       b.plan!=id->plan||b.before!=id->before||!r.fresh||!r.fresh_store||!backup_bound(*r.fresh,b)||
       r.consent.binding!=b||r.consent.mode!=r.mode||r.consent.prior!=r.prior||r.consent.target!=id->after||
       !r.consent.serial||!r.consent.data_loss_ack||!r.consent.retained_ota_risk_ack||!now())return fail();
    const auto& vb=r.verification;
    if(vb.device!=b.device||vb.generation!=b.generation||vb.operation!=b.operation||vb.capacity!=b.geometry||
       vb.reader==0||vb.reader==b.provider||vb.plan!=b.plan||vb.before!=b.before||vb.after!=id->after||
       vb.history!=(b.steps?verification::History::reconciled:verification::History::no_mutation)||
       vb.expires>r.consent.expires||b.qualification.expires>r.consent.expires||!reader.qualified(vb)||
       !prior_ok(r,e,token,*id)||!e.preflight(r,*id)||!e.accept(r.consent)||!now())return fail();
    // Check actual durable fresh snapshot bytes against exact plan before-image.
    // Release the extra backup image before the write executor renders its images.
    {
    auto before=backup::load_full(*r.fresh,*r.fresh_store,token);
    if(!before)return fail();
    const auto hash=platform::sha256(before->view(),token);
    if(!hash||*hash!=id->before)return fail();
    for(auto event:{policy::Event::import,policy::Event::accept_staged,policy::Event::select,policy::Event::open_session,policy::Event::review_plan,policy::Event::approve_backup})
        if(!transition(event))return fail();
    if(!e.accept(r.consent)||!now())return fail();
    if(b.steps==0){
        if(id->before!=id->after)return fail();
        const auto report=verification::verify(vb,*before,*before,reader,ve,clock,token);
        if(report.status!=verification::Status::no_write||!report.full_match||report.compared!=planner::geometry||
           report.matched_digest!=id->after||!e.accept(r.consent)||!transition(policy::Event::already_matches))return fail();
        out.storage=Status::no_write_verified;return out;
    }
    }
    const auto report=runner.run(plan,b,model,vb,clock,token);out.commands=report.commands;
    if(report.outcome!=executor::Outcome::verified||report.steps!=b.steps||!report.commands||
       model.state()!=policy::State::FLASH_VERIFIED||model.storage()!=policy::Storage::flash_verified||
       !e.accept(r.consent)||!now())return fail();
    out.storage=Status::flash_verified;return out;
}
Result finish(const policy::Binding& b,policy::ModelPolicy& model,Evidence& e,const BootApproval* approval,
    ObservationModel& observer,const core::Clock& clock,const core::CancellationToken& token)noexcept{
    Result out{};
    if(!model.bound_to(b)||(model.state()!=policy::State::FLASH_VERIFIED&&model.state()!=policy::State::NO_WRITE_VERIFIED))return out;
    out.storage=storage(model);
    const auto fail=[&]()noexcept{model.revoke();out.recovery_required=true;if(approval)out.boot=Boot::unknown;return out;};
    core::ClockCursor cursor(0);
    const auto transition=[&](const policy::Binding& binding,policy::Event event){
        const auto proof=e.guard(binding,model.state(),event);const auto tick=cursor.sample(clock);
        return tick&&!token.cancelled()&&model.advance(event,proof,*tick,token).has_value();
    };
    if(!approval){
        if(!transition(b,model.state()==policy::State::FLASH_VERIFIED?policy::Event::skip_boot:policy::Event::finish))return fail();
        return out;
    }
    const auto a=*approval;const auto tick=cursor.sample(clock);
    if(!tick||token.cancelled()||a.binding!=b||!a.serial||!a.isolation_confirmed||!a.slot_confirmed||
       *tick>=a.expires||!e.accept(a)||!transition(b,policy::Event::request_boot))return fail();
    const auto before_observe=cursor.sample(clock);
    if(!before_observe||*before_observe>=a.expires||token.cancelled()||!e.accept(a))return fail();
    const auto fresh=observer.observe(a,model,clock,token);
    if(!fresh||fresh->generation<=b.generation||model.state()!=policy::State::BOOT_OBSERVED||!model.boot_observed())return fail();
    auto expected=b;expected.generation=fresh->generation;
    const auto end=cursor.sample(clock);
    if(*fresh!=expected||!model.bound_to(*fresh)||!end||*end>=a.expires||token.cancelled()||!e.accept(a)||
       !transition(*fresh,policy::Event::finish))return fail();
    // M09 verified a fresh generation; M17 never issues a reset permit.
    out.boot=Boot::observed;return out;
}
}
