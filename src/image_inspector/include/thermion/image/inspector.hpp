#pragma once
#include <thermion/core/core.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <optional>

namespace thermion::image {
inline constexpr unsigned contract_version=1;
inline constexpr std::size_t image_limit=8u*1024u*1024u;
inline constexpr std::size_t partition_bytes=0xc00;
using Bytes=std::span<const std::byte>;
enum class Error { truncated, limit, magic, unsupported, malformed, bounds, overlap, checksum, digest_mismatch, digest_unavailable, cancelled };
template<class T> using Result=std::expected<T,Error>;
enum class Algorithm { sha256, md5 };
enum class DigestResult { match, mismatch, unavailable };
// Trusted composition supplies the actual digest implementation (M02 later).
// No default permissive verifier. Match denotes corruption check, not authenticity.
class DigestVerifier {
public:
    virtual ~DigestVerifier()=default;
    [[nodiscard]] virtual DigestResult verify(Algorithm algorithm, Bytes content, Bytes expected) const noexcept=0;
};
enum class Window : std::uint8_t { drom, irom, dram, iram, rtc, unknown, count };
struct Segment {
    std::uint32_t address{}, size{};
    std::size_t file_offset{};
    Window window{Window::unknown};
};
struct Descriptor {
    std::uint32_t secure_version{};
    std::array<std::byte,32> version{}, project{}, sdk{}, elf_digest{};
    std::array<std::byte,16> time{}, date{};
};
struct ImageMetadata {
    std::uint32_t entry{};
    std::uint16_t chip{}, min_revision{}, max_revision{};
    std::uint8_t flash_mode{}, flash_size_code{}, flash_freq_code{}, segment_count{};
    bool appended_sha256_verified{};
    std::size_t file_bytes{}, payload_bytes{}, overhead_bytes{};
    std::array<Segment,16> segments{};
    std::array<std::uint64_t,static_cast<std::size_t>(Window::count)> window_bytes{};
    std::optional<Descriptor> descriptor;
};
struct Partition {
    std::uint8_t type{}, subtype{};
    std::uint32_t offset{}, size{}, flags{};
    std::array<std::byte,16> label{};
};
struct PartitionLayout {
    std::array<Partition,95> entries{};
    std::size_t count{};
    std::uint64_t declared_geometry{}, occupied_bytes{};
    bool md5_verified{};
};
// Input spans must remain immutable for the whole call; outputs own their values.
// No device compatibility, provenance or permission inferred from parse success.
[[nodiscard]] Result<ImageMetadata> inspect_image(Bytes input, const DigestVerifier& verifier,
    const core::CancellationToken& cancel) noexcept;
[[nodiscard]] Result<PartitionLayout> inspect_partition(Bytes input, std::uint64_t geometry,
    std::uint64_t reserved_end, const DigestVerifier& verifier,
    const core::CancellationToken& cancel) noexcept;
}
