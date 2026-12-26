#pragma once
#include <thermion/backup/vault.hpp>
#include <array>
#include <string_view>
namespace thermion::diagnostics {
inline constexpr std::size_t log_line_cap=256,log_byte_cap=1024*1024,log_chunk_cap=4096;
enum class InputStatus : std::uint8_t { collecting,complete,incomplete,invalid,stale,cancelled,limit };
struct LogSummary {
    InputStatus status{InputStatus::collecting};
    std::uint32_t bytes{},lines{},boot_markers{},reset_markers{},panic_markers{},register_dump_markers{},unknown_lines{},malformed_lines{};
    std::uint32_t last_reset_code{};
    bool has_reset_code{};
    // Repetition is descriptive only: no time window or verified reset cause.
    [[nodiscard]] bool repeated_boot_markers()const noexcept{return boot_markers>=3;}
};
// Bounded ASCII event projection; never returns raw text, addresses, paths,
// register values, credentials, or executable commands. No port API.
class LogMonitor final{
public:
    explicit LogMonitor(std::uint64_t generation)noexcept:generation_(generation){}
    LogMonitor(const LogMonitor&)=delete;LogMonitor& operator=(const LogMonitor&)=delete;
    [[nodiscard]] InputStatus feed(std::uint64_t,std::span<const std::byte>,const core::CancellationToken&)noexcept;
    [[nodiscard]] LogSummary finish(std::uint64_t,const core::CancellationToken&)noexcept;
    [[nodiscard]] LogSummary summary()const noexcept{return report_;}
private:
    void line()noexcept;
    InputStatus stop(InputStatus)noexcept;
    std::uint64_t generation_;
    LogSummary report_{};
    std::array<char,log_line_cap> line_{};
    std::size_t used_{};
    bool malformed_{};
};
// Existing values retain their numeric identity. Additive structural-only outcome;
// not a checksum, crash diagnosis, device identity or executable admission.
enum class DumpStatus : std::uint8_t { empty,too_large,unsupported,malformed,elf32_riscv_structure_only,
    checksum_mismatch,cancelled,esp_idf_crc32_structure_only,esp_idf_sha256_structure_only };
inline constexpr std::size_t dump_segment_cap=128,dump_note_cap=4096;
[[nodiscard]] DumpStatus inspect_crash_dump(std::span<const std::byte>)noexcept;
// Explicit v5.3.5 ESP32-C3 ELF+CRC32 flash envelope profile. Inspect only the
// checksum-bound declared image; never interpret unused partition tail bytes.
// CRC detects corruption, not authenticity, producer identity or device safety.
[[nodiscard]] DumpStatus inspect_esp_idf_v535_crc32_dump(std::span<const std::byte>,const core::CancellationToken&)noexcept;
// Explicit separate v5.3.5 ESP32-C3 ELF+SHA-256 profile. The digest covers
// the declared header, ELF and zero padding; it does not authenticate origin.
[[nodiscard]] DumpStatus inspect_esp_idf_v535_sha256_dump(std::span<const std::byte>,const core::CancellationToken&)noexcept;
// Explicit caller-selected profile: never guess a producer or scan for magic.
// Aggregate counts only; unsuccessful/cancelled results expose zero counters.
enum class DumpProfile : std::uint8_t { elf32_riscv, esp_idf_v535_crc32, esp_idf_v535_sha256 };
struct DumpSummary {
    DumpStatus status{DumpStatus::unsupported};
    std::uint32_t load_segments{},note_segments{},notes{},load_file_bytes{},elf_bytes{},padding_bytes{},declared_bytes{};
};
[[nodiscard]] DumpSummary summarize_crash_dump(std::span<const std::byte>,DumpProfile,const core::CancellationToken&)noexcept;
enum class Consistency : std::uint8_t { consistent_samples,different_samples };
struct FlashReadReport {Consistency result;backup::Comparison comparison;};
// Two distinct full records from the same qualified identity, not an
// endurance, electrical health, or actual device readiness assertion.
[[nodiscard]] backup::Result<FlashReadReport> compare_read_samples(const backup::Receipt&,backup::StoreModel&,
    const backup::Receipt&,backup::StoreModel&,const core::CancellationToken&)noexcept;
}
