#pragma once
// M04-private native entry. No admitted construction path in P03-02.
#include <thermion/transport/transport.hpp>
namespace thermion::transport::detail {
class NativeAdmission final {
    NativeAdmission()=delete;
public:
    NativeAdmission(const NativeAdmission&)=delete;
    NativeAdmission(NativeAdmission&&)=delete;
    ~NativeAdmission()=default;
};
#ifdef _WIN32
[[nodiscard]] Result<std::unique_ptr<Backend>> open_exclusive(std::uint16_t,const NativeAdmission&)noexcept;
#endif
}
