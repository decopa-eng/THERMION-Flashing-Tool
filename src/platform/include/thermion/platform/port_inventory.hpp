#pragma once
#include <string>
#include <vector>
#include <expected>
#include <cstddef>
namespace thermion::platform {
inline constexpr std::size_t inventory_limit=256, identity_limit=512;
struct PortRecord {std::wstring instance,port;};
enum class InventoryError { unavailable, incomplete, limit, allocation };
using Inventory=std::expected<std::vector<PortRecord>,InventoryError>;
#ifdef _WIN32
// Passive metadata only; no device handle is opened. No logging.
[[nodiscard]] Inventory enumerate_present_ports() noexcept;
// Window lifetime belongs to caller. No callback, port handle or background worker.
class PortNotifications final {
    explicit PortNotifications(void* handle)noexcept:handle_(handle){}
    void* handle_;
public:
    PortNotifications(const PortNotifications&)=delete;
    PortNotifications& operator=(const PortNotifications&)=delete;
    PortNotifications(PortNotifications&& other)noexcept;
    PortNotifications& operator=(PortNotifications&&)=delete;
    ~PortNotifications();
    [[nodiscard]] static std::expected<PortNotifications,InventoryError> subscribe(void* window)noexcept;
};
#endif
}
