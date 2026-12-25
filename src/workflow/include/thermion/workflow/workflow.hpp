#pragma once
// M17 orchestration only; no mutation or reset capability is exposed here.
#include <thermion/executor/contract.hpp>
#include <thermion/backup/vault.hpp>
#include <thermion/verification/verify.hpp>
#include <optional>
namespace thermion::workflow {
enum class Mode : std::uint8_t {factory,recovery_factory,rollback};
enum class Status : std::uint8_t {blocked,recovery_required,flash_verified,no_write_verified};
enum class Boot : std::uint8_t {not_tested,unknown,observed};
struct Prior {
    std::uint64_t device{},generation{},operation{};
    policy::Digest original_backup{},journal{};
    bool operator==(const Prior&)const noexcept=default;
};
struct Approval {
    policy::Binding binding{};
    Mode mode{};
    Prior prior{};
    policy::Digest target{};
    std::uint64_t serial{};
    core::Tick expires{};
    bool data_loss_ack{},retained_ota_risk_ack{};
    bool operator==(const Approval&)const noexcept=default;
};
struct BootApproval {
    policy::Binding binding{};
    std::uint64_t serial{};
    core::Tick expires{};
    bool isolation_confirmed{},slot_confirmed{};
};
struct Result {
    Status storage{Status::blocked};
    Boot boot{Boot::not_tested};
    bool recovery_required{};
    std::uint32_t commands{};
};
struct Request {
    Mode mode{};
    policy::Binding binding{};
    verification::Binding verification{};
    Approval consent{};
    Prior prior{};
    const backup::Receipt* fresh{};
    backup::StoreModel* fresh_store{};
    const backup::Receipt* original{};
    backup::StoreModel* original_store{};
};
// Independently trusted synthetic composition. No physical implementation.
class Evidence {
public:
    virtual ~Evidence()=default;
    virtual bool preflight(const Request&,const executor::PlanIdentity&)const noexcept=0;
    virtual bool accept(const Approval&)const noexcept=0;
    virtual bool prior_retired(const Prior&)const noexcept=0;
    virtual bool accept(const BootApproval&)const noexcept=0;
    virtual policy::GuardReceipt guard(const policy::Binding&,policy::State,policy::Event)noexcept=0;
};
class ModelRun {
public:
    virtual ~ModelRun()=default;
    virtual executor::Report run(const planner::Plan&,const policy::Binding&,policy::ModelPolicy&,
        const verification::Binding&,const core::Clock&,const core::CancellationToken&)noexcept=0;
};
class ObservationModel {
public:
    virtual ~ObservationModel()=default;
    // Separate M08/M09 composition owns any simulated reset authority.
    // Return only after independently checked new-generation observation.
    virtual std::optional<policy::Binding> observe(const BootApproval&,policy::ModelPolicy&,const core::Clock&,const core::CancellationToken&)noexcept=0;
};
// One operation from IDLE, no implicit resume. On error retire this operation.
[[nodiscard]] Result run(const Request&,const planner::Plan&,policy::ModelPolicy&,ModelRun&,Evidence&,
    verification::ReadModel&,const verification::EvidenceModel&,const core::Clock&,const core::CancellationToken&)noexcept;
// Storage result is preserved even when a separately requested boot fails.
[[nodiscard]] Result finish(const policy::Binding&,policy::ModelPolicy&,Evidence&,const BootApproval*,
    ObservationModel&,const core::Clock&,const core::CancellationToken&)noexcept;
}
