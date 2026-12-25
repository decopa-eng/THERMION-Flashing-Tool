#pragma once
#include <thermion/core/core.hpp>
#include <array>
namespace thermion::diagnostics {
inline constexpr unsigned contract_version=1;
enum class Inventory : std::uint8_t { unknown, absent, unique, ambiguous, incomplete };
enum class Driver : std::uint8_t { unknown, ready, missing, problem };
enum class Access : std::uint8_t { unknown, not_attempted, exclusive, locked, denied, failed };
enum class Transfer : std::uint8_t { unknown, not_attempted, success, timeout, cancelled, removed, failed, draining };
enum class Identity : std::uint8_t { unknown, not_inspected, match, mismatch };
struct Observation {
    std::uint64_t scan{},generation{};
    Inventory inventory{};
    Driver driver{};
    Access access{};
    Transfer transfer{};
    Identity identity{};
};
enum class Finding : std::uint8_t { unknown, stale, inconsistent, absent, ambiguous, incomplete,
    driver_missing, driver_problem, locked, access_denied, access_failed, timeout,
    cancelled, removed, io_failed, draining, identity_mismatch, passive_candidate, inspected_model };
enum class Advice : std::uint8_t { review_evidence, refresh_passive, check_driver_offline,
    close_other_owner_manually, review_permissions, retain_resources, review_isolation, stop_and_review };
struct Report {Finding finding;Advice advice;bool physical_ready{false};bool retain_pending_io{false};};
// Observations are descriptive, not permissions. No handles, commands or callbacks.
// live_generation=0 denotes no qualified model session. No physical-ready output.
[[nodiscard]] Report diagnose(const Observation&,std::uint64_t live_scan,std::uint64_t live_generation) noexcept;
}
