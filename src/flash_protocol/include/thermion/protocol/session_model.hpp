#pragma once
// M07 typed synthetic session boundary, not the ROM/stub implementation.
#include <thermion/core/core.hpp>
#include <string_view>
namespace thermion::protocol {
struct Selection {std::wstring_view instance;std::uint16_t port;std::uint64_t scan;};
enum class Security : std::uint8_t { unknown, unrestricted, restricted };
struct Passport {
    std::uint64_t device{},board{},provider{},profile{};
    std::uint32_t geometry{};
    std::uint16_t chip{};
    Security security{};
    bool operator==(const Passport&)const noexcept=default;
};
enum class Error { unavailable, removed, uncertain, denied };
template<class T>using Result=std::expected<T,Error>;
// Model only. Implementations in tests; no production native adapter admitted.
// All calls synchronous, serialized, bounded synthetic operations. close() must
// retire and drain the model, including after failed open/reset. No raw I/O API.
class SessionModel {
public:
    virtual ~SessionModel()=default;
    [[nodiscard]] virtual Result<void> open(Selection)noexcept=0;
    [[nodiscard]] virtual Result<Passport> inspect()noexcept=0;
    [[nodiscard]] virtual Result<void> enter_boot_model()noexcept=0;
    virtual void close()noexcept=0;
};
}
