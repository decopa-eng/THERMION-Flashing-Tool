#pragma once
// M09 host model: no physical authority, no transport or executor interfaces.
#include <thermion/core/core.hpp>
#include <thermion/policy/planning_facts.hpp>
#include <array>
#include <memory>
#include <span>

namespace thermion::policy {
inline constexpr unsigned permit_contract_version=1;
enum class Prerequisite : std::uint8_t { trusted_package, immutable_plan, unique_device_lease, board_qualified, security_qualified, physical_isolation_confirmed, durable_full_backup, sector_bounds_verified, explicit_destructive_consent, journal_intent_durable, provider_capabilities_qualified, current_before_image_matches, operation_not_cancelled, boot_selection_risk_disposition, count };
enum class State : std::uint8_t { IDLE, OFFLINE_INSPECT, IMPORT_REVIEW, PASSIVE_DISCOVERY, ISOLATION_CONFIRM, SESSION_INSPECT, READ_ONLY_RESULT, DRY_RUN_RESULT, PLAN_REVIEW, BACKUP, ARMED, WRITING, VERIFYING, FLASH_VERIFIED, NO_WRITE_VERIFIED, BOOT_REVIEW, BOOT_OBSERVING, BOOT_OBSERVED, COMPLETE, BLOCKED, RECOVERY_REQUIRED, count };
enum class Event : std::uint8_t { inspect_local, done, import, accept_staged, inspect_device, select, open_session, inspect_done, finish, dry_run_done, review_plan, approve_backup, arm, already_matches, execute, writes_finished, full_match, skip_boot, request_boot, approved_reset, decline_reset, observed_expected_boot, close, start_new_recovery, pre_mutation_failure, uncertain_failure, qualification_lost, count };
enum class Guard : std::uint8_t { bounded_local_intake, no_device_access, idle_and_bounded_local_intake, immutable_staged_package, explicit_read_only_request, unique_passive_candidate, qualified_open_reset_profile_and_explicit_isolation, read_only_scope_complete, safe_session_release, trusted_pure_plan_and_no_flash_mutation, fresh_qualified_session_and_trusted_plan, explicit_plan_and_data_loss_consent, all_14_permit_prerequisites_and_nonempty_write_set, durable_snapshot_full_readback_matches_zero_write_plan, live_bound_permit_and_nonempty_write_set, all_planned_steps_reconciled, strong_full_geometry_after_image_match, report_flash_verified_boot_not_tested, report_no_write_verified_boot_not_tested, fresh_isolation_and_expected_boot_identity, separate_live_single_use_boot_permit, report_prior_flash_or_no_write_verified_boot_not_tested, bounded_new_generation_expected_identity, report_boot_observed_not_physical_acceptance, safe_session_release_and_retire_all_authority, retired_authority_explicit_new_recovery_request, no_flash_mutation_no_unqualified_reset, retire_all_authority_and_preserve_journal, preserve_storage_receipt_no_reset_retire_authority, count };
enum class Authority : std::uint8_t { NONE, SESSION, FLASH, BOOT_RESET };
struct Edge {State from;Event event;State to;Guard guard;Authority authority;};
[[nodiscard]] std::span<const Edge> edges() noexcept;
[[nodiscard]] const Edge* find_edge(State,Event) noexcept;
using Digest=std::array<std::byte,32>;
// Typed synthetic qualification snapshot. No self-attestation is trusted:
// the injected model verifier must independently accept the complete binding.
struct Qualification {
    std::uint64_t expected_board{}, observed_board{}, expected_profile{}, observed_profile{};
    std::uint16_t chip{};
    std::uint32_t observed_geometry{};
    Observation normal_rom{}, secure_boot_disabled{}, encryption_disabled{}, download_enabled{},
        full_readback{}, exact_erase_footprint{}, full_block_rewrite{}, header_preserved{},
        heater_isolated{}, isolation_witness{}, lease_live{}, consent_live{};
    core::Tick expires{};
    bool operator==(const Qualification&)const noexcept=default;
};
struct Binding {
    std::uint64_t device{}, generation{}, provider{}, operation{};
    std::uint32_t geometry{}, steps{};
    Digest package{}, plan{}, before{}, backup{}, journal{};
    Qualification qualification{};
    bool operator==(const Binding&)const noexcept=default;
};
enum class Source : std::uint8_t { package, planner, session, policy, consent, backup, journal, provider, verification, cancellation };
inline constexpr std::uint32_t no_step=0xffffffffu;
struct Receipt {
    Prerequisite kind{};
    Source source{};
    Observation verdict{};
    Binding binding{};
    std::uint64_t serial{};
    core::Tick expires{};
    std::uint32_t step{no_step};
};
using Receipts=std::array<Receipt,14>;
struct GuardReceipt {Guard kind{};Observation verdict{};Binding binding{};std::uint64_t serial{};core::Tick expires{};State from{State::count};Event event{Event::count};std::uint32_t step{no_step};};
// Injected trusted boundary for HOST MODEL ONLY. No implementation for physical
// evidence exists here. Raw receipt values and PlanningFacts never mint authority.
class ModelVerifier {
public:
    virtual ~ModelVerifier()=default;
    [[nodiscard]] virtual bool accept_live(const Binding&)const noexcept=0;
    // Observation-only new generation; historic ROM qualification is not a
    // claim that application firmware is currently in ROM mode.
    [[nodiscard]] virtual bool accept_boot_observation(const GuardReceipt&)const noexcept=0;
    [[nodiscard]] virtual bool accept(const Receipt&)const noexcept=0;
    [[nodiscard]] virtual bool accept(const GuardReceipt&)const noexcept=0;
};
enum class Error : std::uint8_t { invalid, wrong_state, evidence, expired, stale, cancelled, regression, retired, allocation, unreconciled };
template<class T> using Result=std::expected<T,Error>;
enum class Storage : std::uint8_t { none, flash_verified, no_write_verified };
class ModelPolicy final {
    struct Identity {};
public:
    class Permit final {
        friend class ModelPolicy;
        Permit(std::shared_ptr<const Identity> owner,Binding b,core::Tick until)noexcept:
            owner_(std::move(owner)),binding_(b),until_(until){}
        std::shared_ptr<const Identity> owner_;
        Binding binding_;
        core::Tick until_;
    public:
        Permit(const Permit&)=delete;Permit& operator=(const Permit&)=delete;
        Permit(Permit&&)noexcept=default;Permit& operator=(Permit&&)=delete;
    };
    class BootPermit final {
        friend class ModelPolicy;
        BootPermit(std::shared_ptr<const Identity> owner,Binding b,core::Tick until)noexcept:
            owner_(std::move(owner)),binding_(b),until_(until){}
        std::shared_ptr<const Identity> owner_;
        Binding binding_;
        core::Tick until_;
    public:
        BootPermit(const BootPermit&)=delete;BootPermit& operator=(const BootPermit&)=delete;
        BootPermit(BootPermit&&)noexcept=default;BootPermit& operator=(BootPermit&&)=delete;
    };
    ModelPolicy(const ModelPolicy&)=delete;ModelPolicy& operator=(const ModelPolicy&)=delete;
    ModelPolicy(ModelPolicy&&)=delete;ModelPolicy& operator=(ModelPolicy&&)=delete;
    [[nodiscard]] static Result<std::unique_ptr<ModelPolicy>> create(Binding,const ModelVerifier&)noexcept;
    [[nodiscard]] State state()const noexcept{return state_;}
    [[nodiscard]] Storage storage()const noexcept{return storage_;}
    [[nodiscard]] std::uint32_t completed_steps()const noexcept{return completed_;}
    [[nodiscard]] bool boot_observed()const noexcept{return boot_observed_;}
    [[nodiscard]] Result<void> advance(Event,const GuardReceipt&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<Permit> arm(const Receipts&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<void> execute(const Permit&,const Receipts&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<void> dispatch(const Permit&,const Receipts&,std::uint32_t step,core::Tick,const core::CancellationToken&)noexcept;
    // Revalidate the same pending step before each bounded model command.
    [[nodiscard]] Result<core::Tick> checkpoint(const Permit&,const Receipts&,std::uint32_t step,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] bool bound_to(const Binding& b)const noexcept{return binding_==b&&!retired_;}
    [[nodiscard]] Result<void> reconcile(const GuardReceipt&,std::uint32_t step,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<BootPermit> issue_boot(const GuardReceipt&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<void> reset(BootPermit&,const GuardReceipt&,core::Tick,const core::CancellationToken&)noexcept;
    void revoke()noexcept;
private:
    ModelPolicy(Binding b,const ModelVerifier& v,std::shared_ptr<const Identity> i)noexcept:
        binding_(b),verifier_(v),identity_(std::move(i)){}
    [[nodiscard]] Result<void> time(core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<core::Tick> evidence(const Receipts&,core::Tick,std::uint32_t)const noexcept;
    [[nodiscard]] bool guard(const GuardReceipt&,Guard,Event,core::Tick,std::uint32_t step=no_step,bool new_generation=false)const noexcept;
    [[nodiscard]] Result<void> validate(const Permit&,const Receipts&,core::Tick,const core::CancellationToken&)noexcept;
    Binding binding_;
    const ModelVerifier& verifier_;
    std::shared_ptr<const Identity> identity_;
    State state_{State::IDLE};
    Storage storage_{Storage::none};
    core::Tick last_{},observation_until_{},active_until_{};
    core::CancellationToken original_token_;
    bool token_bound_{};
    std::uint32_t completed_{};
    bool pending_{},retired_{},boot_issued_{},boot_observed_{};
};
}
