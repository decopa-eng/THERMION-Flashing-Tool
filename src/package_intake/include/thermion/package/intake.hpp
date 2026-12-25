#pragma once
#include <thermion/core/core.hpp>
#include <thermion/platform/sha256.hpp>
#include <thermion/platform/intake.hpp>
#include <array>
#include <string_view>
namespace thermion::package {
enum class Error {manifest,role,name,length,digest,allocation,cancelled,moved_from};
template<class T>using Result=std::expected<T,Error>;
enum class Role : std::uint8_t {bootloader,partition,nvs,ota_metadata,application};
struct Identity {Role role;std::string_view name;std::uint32_t offset,length;std::string_view sha256;};
struct Input {std::string_view name;std::span<const std::byte> bytes;};
inline constexpr std::size_t role_count=5,manifest_cap=2048,payload_bytes=1371568;
// Content match only: not provenance, physical admission or write permission.
class Staged final{
public:
    Staged(const Staged&)=delete;Staged& operator=(const Staged&)=delete;
    Staged(Staged&& other)noexcept;Staged& operator=(Staged&&)=delete;
    [[nodiscard]] Result<std::span<const std::byte>> bytes(Role)const & noexcept;
    Result<std::span<const std::byte>> bytes(Role)const &&=delete;
    [[nodiscard]] Result<void> recheck(const core::CancellationToken&)const noexcept;
private:
    friend Result<Staged> stage_factory(std::string_view,std::span<const Input>,const core::CancellationToken&)noexcept;
    explicit Staged(std::vector<std::byte> data)noexcept:data_(std::move(data)){}
    std::vector<std::byte> data_;
    bool live_{true};
};
[[nodiscard]] std::span<const Identity,role_count> factory_catalog()noexcept;
// Stable input memory only; no file or archive opening.
[[nodiscard]] Result<Staged> stage_factory(std::string_view,std::span<const Input>,const core::CancellationToken&)noexcept;
// Pure bridge from immutable M02 capture; no path reopening.
[[nodiscard]] Result<Staged> stage_capture(const platform::intake::Capture&,const core::CancellationToken&)noexcept;
}
