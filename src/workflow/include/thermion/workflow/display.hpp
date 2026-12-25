#pragma once
// M17 -> M18 descriptive data only. No transport, policy or command types.
#include <thermion/core/core.hpp>
#include <array>
#include <optional>
namespace thermion::workflow::display {
inline constexpr std::size_t sectors=1024;
inline constexpr std::uint32_t sector_bytes=4096,geometry=4194304;
enum class Phase : std::uint8_t {idle,offline,import_review,passive,isolation,inspection,read_only,dry_run,plan_review,backup,armed,writing,verifying,flash_verified,no_write_verified,boot_review,boot_observing,boot_observed,complete,blocked,recovery_required,count};
enum class Fact : std::uint8_t {unknown,no,yes};
enum class Storage : std::uint8_t {unknown,flash_verified,no_write_verified};
enum class Boot : std::uint8_t {not_tested,unknown,observed};
enum class Mark : std::uint8_t {unknown,planned_write,expected_retained};
struct FlashMap {
    bool known{};
    std::array<Mark,sectors> marks{};
    bool operator==(const FlashMap&)const noexcept=default;
};
struct Transfer {std::uint64_t bytes{},milliseconds{};bool operator==(const Transfer&)const noexcept=default;};
// Descriptive adjacency only, never a guard or authorization decision.
[[nodiscard]] bool transition_allowed(Phase from,Phase to)noexcept;
enum class LogState : std::uint8_t {complete,incomplete,unavailable};
struct Diagnostic {
    LogState state{LogState::unavailable};
    std::uint32_t lines{},boot_markers{},panic_markers{},malformed_lines{};
    bool operator==(const Diagnostic&)const noexcept=default;
};
enum class ReportState : std::uint8_t {unknown,blocked,interrupted,flash_verified,no_write_verified};
enum class JournalState : std::uint8_t {not_supplied,unreadable,incomplete,complete};
struct ReportSummary {
    ReportState state{ReportState::unknown};
    Boot boot{Boot::unknown};
    JournalState journal{JournalState::not_supplied};
    std::uint32_t planned{},verified{};
    bool pending{};
    bool operator==(const ReportSummary&)const noexcept=default;
};
struct Frame {
    std::uint64_t operation{},generation{},sequence{};
    Phase phase{Phase::idle};
    Fact connected{},package_trusted{},isolated{},preflight{},prior_retired{};
    Storage storage{};
    Boot boot{};
    FlashMap map{};
    std::optional<std::uint32_t> reconciled;
    std::optional<Transfer> transfer;
    std::optional<Diagnostic> diagnostic;
    std::optional<ReportSummary> report;
    bool operator==(const Frame&)const noexcept=default;
};
}
