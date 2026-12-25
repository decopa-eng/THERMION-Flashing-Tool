#pragma once
// M14-private HOST_MODEL interface. Only synthetic providers are admitted.
// No serial, native, or physical provider may implement this contract yet.
#include <thermion/executor/contract.hpp>
#include <thermion/journal/journal.hpp>
#include <thermion/verification/verify.hpp>
namespace thermion::executor {
enum class Command { acknowledged,proven_no_effect,uncertain };
using Sector=std::array<std::byte,4096>;
// Private mutation boundary, only M14 invokes these commands. 4 KiB
// sector and 256 byte page profile; no arbitrary command, reset, or erase-all.
class Device {
public:
    virtual ~Device()=default;
    virtual bool live(const policy::Binding&)const noexcept=0;
    virtual core::Result<std::size_t> read(const policy::Binding&,std::uint32_t,std::span<std::byte>)noexcept=0;
    virtual Command erase_sector(const policy::Binding&,std::uint32_t)noexcept=0;
    virtual Command program_page(const policy::Binding&,std::uint32_t,std::span<const std::byte,256>)noexcept=0;
};
class Evidence {
public:
    virtual ~Evidence()=default;
    // Trusted composition verifies durable backup, exact plan, independent
    // source and actual readback; not a production evidence issuer.
    virtual bool admit(const policy::Binding&,const PlanIdentity&)const noexcept=0;
    virtual policy::Receipts receipts(const policy::Binding&,std::uint32_t,const journal::Digest&)noexcept=0;
    virtual policy::GuardReceipt guard(const policy::Binding&,policy::State,policy::Event,std::uint32_t)noexcept=0;
};
[[nodiscard]] Report execute(const planner::Plan&,policy::Binding,policy::ModelPolicy&,journal::Writer&,
    Device&,Evidence&,verification::Binding,verification::ReadModel&,const verification::EvidenceModel&,
    const core::Clock&,const core::CancellationToken&)noexcept;
}
