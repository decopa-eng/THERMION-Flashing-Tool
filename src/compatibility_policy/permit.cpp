#include <thermion/policy/permit.hpp>
#include <algorithm>
#include <limits>

namespace thermion::policy {
namespace {
constexpr std::array<Edge,45> graph{{
    {State::IDLE,Event::inspect_local,State::OFFLINE_INSPECT,Guard::bounded_local_intake,Authority::NONE},
    {State::OFFLINE_INSPECT,Event::done,State::IDLE,Guard::no_device_access,Authority::NONE},
    {State::IDLE,Event::import,State::IMPORT_REVIEW,Guard::idle_and_bounded_local_intake,Authority::NONE},
    {State::IMPORT_REVIEW,Event::accept_staged,State::PASSIVE_DISCOVERY,Guard::immutable_staged_package,Authority::NONE},
    {State::IDLE,Event::inspect_device,State::PASSIVE_DISCOVERY,Guard::explicit_read_only_request,Authority::NONE},
    {State::PASSIVE_DISCOVERY,Event::select,State::ISOLATION_CONFIRM,Guard::unique_passive_candidate,Authority::NONE},
    {State::ISOLATION_CONFIRM,Event::open_session,State::SESSION_INSPECT,Guard::qualified_open_reset_profile_and_explicit_isolation,Authority::SESSION},
    {State::SESSION_INSPECT,Event::inspect_done,State::READ_ONLY_RESULT,Guard::read_only_scope_complete,Authority::NONE},
    {State::READ_ONLY_RESULT,Event::finish,State::IDLE,Guard::safe_session_release,Authority::NONE},
    {State::SESSION_INSPECT,Event::dry_run_done,State::DRY_RUN_RESULT,Guard::trusted_pure_plan_and_no_flash_mutation,Authority::NONE},
    {State::DRY_RUN_RESULT,Event::finish,State::IDLE,Guard::safe_session_release,Authority::NONE},
    {State::SESSION_INSPECT,Event::review_plan,State::PLAN_REVIEW,Guard::fresh_qualified_session_and_trusted_plan,Authority::NONE},
    {State::PLAN_REVIEW,Event::approve_backup,State::BACKUP,Guard::explicit_plan_and_data_loss_consent,Authority::NONE},
    {State::BACKUP,Event::arm,State::ARMED,Guard::all_14_permit_prerequisites_and_nonempty_write_set,Authority::NONE},
    {State::BACKUP,Event::already_matches,State::NO_WRITE_VERIFIED,Guard::durable_snapshot_full_readback_matches_zero_write_plan,Authority::NONE},
    {State::ARMED,Event::execute,State::WRITING,Guard::live_bound_permit_and_nonempty_write_set,Authority::FLASH},
    {State::WRITING,Event::writes_finished,State::VERIFYING,Guard::all_planned_steps_reconciled,Authority::NONE},
    {State::VERIFYING,Event::full_match,State::FLASH_VERIFIED,Guard::strong_full_geometry_after_image_match,Authority::NONE},
    {State::FLASH_VERIFIED,Event::skip_boot,State::COMPLETE,Guard::report_flash_verified_boot_not_tested,Authority::NONE},
    {State::NO_WRITE_VERIFIED,Event::finish,State::COMPLETE,Guard::report_no_write_verified_boot_not_tested,Authority::NONE},
    {State::FLASH_VERIFIED,Event::request_boot,State::BOOT_REVIEW,Guard::fresh_isolation_and_expected_boot_identity,Authority::NONE},
    {State::NO_WRITE_VERIFIED,Event::request_boot,State::BOOT_REVIEW,Guard::fresh_isolation_and_expected_boot_identity,Authority::NONE},
    {State::BOOT_REVIEW,Event::approved_reset,State::BOOT_OBSERVING,Guard::separate_live_single_use_boot_permit,Authority::BOOT_RESET},
    {State::BOOT_REVIEW,Event::decline_reset,State::COMPLETE,Guard::report_prior_flash_or_no_write_verified_boot_not_tested,Authority::NONE},
    {State::BOOT_OBSERVING,Event::observed_expected_boot,State::BOOT_OBSERVED,Guard::bounded_new_generation_expected_identity,Authority::NONE},
    {State::BOOT_OBSERVED,Event::finish,State::COMPLETE,Guard::report_boot_observed_not_physical_acceptance,Authority::NONE},
    {State::COMPLETE,Event::close,State::IDLE,Guard::safe_session_release_and_retire_all_authority,Authority::NONE},
    {State::BLOCKED,Event::close,State::IDLE,Guard::safe_session_release_and_retire_all_authority,Authority::NONE},
    {State::RECOVERY_REQUIRED,Event::start_new_recovery,State::PASSIVE_DISCOVERY,Guard::retired_authority_explicit_new_recovery_request,Authority::NONE},
    {State::OFFLINE_INSPECT,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::IMPORT_REVIEW,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::PASSIVE_DISCOVERY,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::ISOLATION_CONFIRM,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::SESSION_INSPECT,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::READ_ONLY_RESULT,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::DRY_RUN_RESULT,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::PLAN_REVIEW,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::BACKUP,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::ARMED,Event::pre_mutation_failure,State::BLOCKED,Guard::no_flash_mutation_no_unqualified_reset,Authority::NONE},
    {State::WRITING,Event::uncertain_failure,State::RECOVERY_REQUIRED,Guard::retire_all_authority_and_preserve_journal,Authority::NONE},
    {State::VERIFYING,Event::uncertain_failure,State::RECOVERY_REQUIRED,Guard::retire_all_authority_and_preserve_journal,Authority::NONE},
    {State::BOOT_OBSERVING,Event::uncertain_failure,State::RECOVERY_REQUIRED,Guard::retire_all_authority_and_preserve_journal,Authority::NONE},
    {State::FLASH_VERIFIED,Event::qualification_lost,State::RECOVERY_REQUIRED,Guard::preserve_storage_receipt_no_reset_retire_authority,Authority::NONE},
    {State::NO_WRITE_VERIFIED,Event::qualification_lost,State::RECOVERY_REQUIRED,Guard::preserve_storage_receipt_no_reset_retire_authority,Authority::NONE},
    {State::BOOT_REVIEW,Event::qualification_lost,State::RECOVERY_REQUIRED,Guard::preserve_storage_receipt_no_reset_retire_authority,Authority::NONE}
}};
constexpr std::array<Source,14> sources{Source::package,Source::planner,Source::session,Source::policy,
    Source::policy,Source::consent,Source::backup,Source::planner,Source::consent,Source::journal,
    Source::provider,Source::verification,Source::cancellation,Source::policy};
bool nonzero(const Digest& d)noexcept{return std::any_of(d.begin(),d.end(),[](std::byte b){return b!=std::byte{0};});}
bool qualified(const Binding& b)noexcept{
    const auto& q=b.qualification;
    if(q.expected_board==0||q.expected_board!=q.observed_board||
       q.expected_profile==0||q.expected_profile!=q.observed_profile||
       q.chip!=5||q.observed_geometry!=b.geometry||q.expires==0)return false;
    const std::array facts{q.normal_rom,q.secure_boot_disabled,q.encryption_disabled,q.download_enabled,
        q.full_readback,q.exact_erase_footprint,q.full_block_rewrite,q.header_preserved,
        q.heater_isolated,q.isolation_witness,q.lease_live,q.consent_live};
    return std::all_of(facts.begin(),facts.end(),[](Observation o){return o==Observation::yes;});
}
bool valid(const Binding& b)noexcept{
    return b.device!=0&&b.generation!=0&&b.provider!=0&&b.operation!=0&&b.geometry==0x400000&&b.steps<=1024&&qualified(b)&&
        nonzero(b.package)&&nonzero(b.plan)&&nonzero(b.before)&&nonzero(b.backup)&&nonzero(b.journal);
}
bool exceptional(Event e)noexcept{return e==Event::pre_mutation_failure||e==Event::uncertain_failure||e==Event::qualification_lost;}
}
std::span<const Edge> edges()noexcept{return graph;}
const Edge* find_edge(State s,Event e)noexcept{
    for(const auto& x:graph)if(x.from==s&&x.event==e)return &x;
    return nullptr;
}
Result<std::unique_ptr<ModelPolicy>> ModelPolicy::create(Binding b,const ModelVerifier& v)noexcept{
    if(!valid(b))return std::unexpected(Error::invalid);
    try{return std::unique_ptr<ModelPolicy>(new ModelPolicy(b,v,std::make_shared<const Identity>()));}
    catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
void ModelPolicy::revoke()noexcept{
    for(auto e:{Event::pre_mutation_failure,Event::uncertain_failure,Event::qualification_lost}){
        if(const auto* x=find_edge(state_,e)){state_=x->to;break;}
    }
    retired_=true;pending_=false;identity_.reset();
}
Result<void> ModelPolicy::time(core::Tick now,const core::CancellationToken& c)noexcept{
    if(retired_)return std::unexpected(Error::retired);
    if(!token_bound_){original_token_=c;token_bound_=true;}
    if(c.cancelled()||original_token_.cancelled()){revoke();return std::unexpected(Error::cancelled);}
    if(now<last_){revoke();return std::unexpected(Error::regression);}
    last_=now;
    if(now>=binding_.qualification.expires||
       (active_until_!=0&&now>=active_until_&&(state_==State::ARMED||state_==State::WRITING||state_==State::VERIFYING))){
        revoke();return std::unexpected(Error::expired);
    }
    // After reset the old lease is retired. The observation guard alone may
    // admit a fresh generation; never require or revive the old live lease.
    if(state_!=State::BOOT_OBSERVING&&state_!=State::BOOT_OBSERVED&&!verifier_.accept_live(binding_)){revoke();return std::unexpected(Error::evidence);}
    if(c.cancelled()||original_token_.cancelled()){revoke();return std::unexpected(Error::cancelled);}
    return {};
}
Result<core::Tick> ModelPolicy::evidence(const Receipts& rs,core::Tick now,std::uint32_t step)const noexcept{
    core::Tick until=std::numeric_limits<core::Tick>::max();
    for(std::size_t i=0;i<rs.size();++i){
        const auto& r=rs[i];
        const bool per_step=i==static_cast<std::size_t>(Prerequisite::journal_intent_durable)||i==static_cast<std::size_t>(Prerequisite::current_before_image_matches);
        if(r.step!=(per_step?step:no_step)||r.kind!=static_cast<Prerequisite>(i)||r.source!=sources[i]||r.verdict!=Observation::yes||
            r.binding!=binding_||r.serial==0)return std::unexpected(Error::evidence);
        if(now>=r.expires)return std::unexpected(Error::expired);
        for(std::size_t j=0;j<i;++j)if(rs[j].serial==r.serial)return std::unexpected(Error::evidence);
        if(!verifier_.accept(r))return std::unexpected(Error::evidence);
        until=std::min(until,r.expires);
    }
    return until;
}
bool ModelPolicy::guard(const GuardReceipt& r,Guard kind,Event event,core::Tick now,std::uint32_t step,bool fresh)const noexcept{
    if(r.from!=state_||r.event!=event||r.step!=step||r.kind!=kind||r.verdict!=Observation::yes||r.serial==0||now>=r.expires)return false;
    if(fresh){
        auto expected=binding_;if(r.binding.generation<=expected.generation)return false;
        expected.generation=r.binding.generation;if(r.binding!=expected)return false;
    }else if(r.binding!=binding_)return false;
    return verifier_.accept(r)&&(!fresh||verifier_.accept_boot_observation(r));
}
Result<void> ModelPolicy::advance(Event e,const GuardReceipt& r,core::Tick now,const core::CancellationToken& c)noexcept{
    // Cleanup and explicit new-recovery routing are allowed after retirement, never rearm this instance.
    if(retired_){
        const auto* x=find_edge(state_,e);
        if((e==Event::close||e==Event::start_new_recovery)&&x&&now>=last_&&guard(r,x->guard,e,now)){
            last_=now;state_=x->to;return {};
        }
        return std::unexpected(Error::retired);
    }
    if(const auto ok=time(now,c);!ok)return ok;
    const auto* x=find_edge(state_,e);if(!x)return std::unexpected(Error::wrong_state);
    if(exceptional(e)){revoke();return {};}
    if(e==Event::arm||e==Event::execute||e==Event::approved_reset)return std::unexpected(Error::wrong_state);
    if(e==Event::already_matches&&binding_.steps!=0)return std::unexpected(Error::invalid);
    if(e==Event::writes_finished&&(pending_||completed_!=binding_.steps))return std::unexpected(Error::unreconciled);
    if(e==Event::observed_expected_boot&&now>=observation_until_){revoke();return std::unexpected(Error::expired);}
    if(!guard(r,x->guard,e,now,no_step,e==Event::observed_expected_boot)){
        if(state_==State::WRITING||state_==State::VERIFYING||state_==State::BOOT_REVIEW||state_==State::BOOT_OBSERVING)revoke();
        return std::unexpected(Error::evidence);
    }
    if(const auto ok=time(now,c);!ok)return ok;
    state_=x->to;
    if(e==Event::already_matches)storage_=Storage::no_write_verified;
    if(e==Event::full_match)storage_=Storage::flash_verified;
    if(e==Event::observed_expected_boot){boot_observed_=true;binding_.generation=r.binding.generation;}
    if(state_==State::IDLE||state_==State::COMPLETE){retired_=true;identity_.reset();}
    return {};
}
Result<ModelPolicy::Permit> ModelPolicy::arm(const Receipts& rs,core::Tick now,const core::CancellationToken& c)noexcept{
    if(const auto ok=time(now,c);!ok)return std::unexpected(ok.error());
    if(state_!=State::BACKUP||binding_.steps==0)return std::unexpected(Error::wrong_state);
    const auto until=evidence(rs,now,0);if(!until)return std::unexpected(until.error());
    if(const auto ok=time(now,c);!ok)return std::unexpected(ok.error());
    active_until_=std::min(*until,binding_.qualification.expires);
    state_=State::ARMED;return Permit(identity_,binding_,active_until_);
}
Result<void> ModelPolicy::validate(const Permit& p,const Receipts& rs,core::Tick now,const core::CancellationToken& c)noexcept{
    if(const auto ok=time(now,c);!ok)return ok;
    if(!p.owner_||p.owner_!=identity_||p.binding_!=binding_){revoke();return std::unexpected(Error::stale);}
    if(now>=p.until_){revoke();return std::unexpected(Error::expired);}
    const auto current=evidence(rs,now,completed_);if(!current){revoke();return std::unexpected(current.error());}
    active_until_=std::min(active_until_,*current);
    if(const auto ok=time(now,c);!ok)return ok;
    return {};
}
Result<void> ModelPolicy::execute(const Permit& p,const Receipts& rs,core::Tick now,const core::CancellationToken& c)noexcept{
    if(state_!=State::ARMED)return std::unexpected(Error::wrong_state);
    if(const auto ok=validate(p,rs,now,c);!ok)return ok;
    state_=State::WRITING;return {};
}
Result<void> ModelPolicy::dispatch(const Permit& p,const Receipts& rs,std::uint32_t step,core::Tick now,const core::CancellationToken& c)noexcept{
    if(state_!=State::WRITING)return std::unexpected(Error::wrong_state);
    if(const auto ok=validate(p,rs,now,c);!ok)return ok;
    if(pending_||step!=completed_||step>=binding_.steps){revoke();return std::unexpected(Error::unreconciled);}
    pending_=true;return {};
}
Result<core::Tick> ModelPolicy::checkpoint(const Permit& p,const Receipts& rs,std::uint32_t step,core::Tick now,const core::CancellationToken& c)noexcept{
    if(state_!=State::WRITING)return std::unexpected(Error::wrong_state);
    if(const auto ok=validate(p,rs,now,c);!ok)return std::unexpected(ok.error());
    if(!pending_||step!=completed_||step>=binding_.steps){revoke();return std::unexpected(Error::unreconciled);}
    return active_until_;
}
Result<void> ModelPolicy::reconcile(const GuardReceipt& r,std::uint32_t step,core::Tick now,const core::CancellationToken& c)noexcept{
    if(state_!=State::WRITING)return std::unexpected(Error::wrong_state);
    if(const auto ok=time(now,c);!ok)return ok;
    if(!pending_||step!=completed_||!guard(r,Guard::all_planned_steps_reconciled,Event::writes_finished,now,step)){
        revoke();return std::unexpected(Error::unreconciled);
    }
    if(const auto ok=time(now,c);!ok)return ok;
    pending_=false;++completed_;return {};
}
Result<ModelPolicy::BootPermit> ModelPolicy::issue_boot(const GuardReceipt& r,core::Tick now,const core::CancellationToken& c)noexcept{
    if(const auto ok=time(now,c);!ok)return std::unexpected(ok.error());
    if(state_!=State::BOOT_REVIEW||storage_==Storage::none||boot_issued_)return std::unexpected(Error::wrong_state);
    if(!guard(r,Guard::separate_live_single_use_boot_permit,Event::approved_reset,now))return std::unexpected(Error::evidence);
    if(const auto ok=time(now,c);!ok)return std::unexpected(ok.error());
    boot_issued_=true;return BootPermit(identity_,binding_,std::min(r.expires,binding_.qualification.expires));
}
Result<void> ModelPolicy::reset(BootPermit& p,const GuardReceipt& r,core::Tick now,const core::CancellationToken& c)noexcept{
    if(state_!=State::BOOT_REVIEW)return std::unexpected(Error::wrong_state);
    if(const auto ok=time(now,c);!ok)return ok;
    if(!p.owner_||p.owner_!=identity_||p.binding_!=binding_){revoke();return std::unexpected(Error::stale);}
    if(now>=p.until_){revoke();return std::unexpected(Error::expired);}
    if(!guard(r,Guard::separate_live_single_use_boot_permit,Event::approved_reset,now)){revoke();return std::unexpected(Error::evidence);}
    if(const auto ok=time(now,c);!ok)return ok;
    observation_until_=std::min(p.until_,r.expires);p.owner_.reset();identity_.reset();state_=State::BOOT_OBSERVING;return {};
}
}
