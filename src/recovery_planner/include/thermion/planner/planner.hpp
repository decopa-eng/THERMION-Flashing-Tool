#pragma once
#include <thermion/core/core.hpp>
#include <thermion/image/inspector.hpp>
#include <thermion/policy/planning_facts.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

namespace thermion::planner {
inline constexpr unsigned contract_version=1;
inline constexpr std::uint32_t geometry=0x400000, sector=4096;
enum class Role : std::uint8_t { bootloader, partition, nvs, ota_metadata, application };
struct RoleSpec {Role role;std::uint32_t offset,bytes,region_end;};
inline constexpr std::array<RoleSpec,5> catalog{{
    {Role::bootloader,0,21648,0x8000},
    {Role::partition,0x8000,3072,0x9000},
    {Role::nvs,0x9000,20480,0xe000},
    {Role::ota_metadata,0xe000,8192,0x10000},
    {Role::application,0x10000,1318176,0x1f0000}
}};
inline constexpr std::size_t payload_bytes=1371568;
enum class Variant : std::uint8_t { factory, bootloader_repair, partition_repair, nvs_reset, ota_recovery, application_repair, preserve_configuration };
enum class Error : std::uint8_t { cancelled, incomplete, unsupported, layout_mismatch, layout_unverified, erase_footprint, invalid_range, malformed_payload };
enum class Phase : std::uint8_t { data, structural, boot_selection };
struct Block {
    std::uint32_t offset{},bytes{};
    Role role{};
    Phase phase{};
    std::uint32_t changed_bytes{},retained_bytes{};
};
struct Summary {
    std::size_t blocks{};
    std::uint64_t selected_bytes{},changed_bytes{},erase_bytes{},retained_in_erase{};
    bool nvs_selected{},nvs_changes{},ota_selected{},retained_ota1_risk{},current_layout_invalid{};
};
template<class T>using Result=std::expected<T,Error>;
class Plan final {
public:
    Plan(const Plan&)=delete;
    Plan& operator=(const Plan&)=delete;
    Plan(Plan&& other) noexcept;
    Plan& operator=(Plan&&)=delete;
    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] Summary summary() const noexcept;
    [[nodiscard]] Variant variant() const noexcept{return variant_;}
    [[nodiscard]] std::span<const Block> blocks() const & noexcept;
    std::span<const Block> blocks() const &&=delete;
    // Render exact expected complete after-image in bounded chunks (<=64 KiB).
    // No hardware I/O, no permit, no implicit erase or boot.
    [[nodiscard]] Result<void> expected_after(std::uint32_t offset,std::span<std::byte> out) const noexcept;
    [[nodiscard]] Result<void> before(std::uint32_t offset,std::span<std::byte> out) const noexcept;
private:
    Plan(core::OwnedBytes&& snapshot,core::OwnedBytes&& payload,Variant v) noexcept;
    friend Result<Plan> make_plan(core::OwnedBytes,core::OwnedBytes,Variant,const policy::PlanningFacts&,
        bool,const image::DigestVerifier&,const core::CancellationToken&) noexcept;
    core::OwnedBytes snapshot_,payload_;
    Variant variant_;
    std::array<Block,geometry/sector> blocks_{};
    Summary summary_{};
    bool active_{true};
};
// snapshot is exact full geometry; payload is five concatenated roles in catalog order.
// Inputs move into the immutable plan; caller must establish trust and freshness later.
// allow_invalid_current_layout is an explicit offline repair choice, not authorization.
[[nodiscard]] Result<Plan> make_plan(core::OwnedBytes snapshot,core::OwnedBytes payload,Variant variant,
    const policy::PlanningFacts& facts,bool allow_invalid_current_layout,
    const image::DigestVerifier& verifier,const core::CancellationToken& cancel) noexcept;
}
