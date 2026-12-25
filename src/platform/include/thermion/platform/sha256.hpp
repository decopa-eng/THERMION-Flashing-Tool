#pragma once
#include <thermion/core/core.hpp>
#include <array>
namespace thermion::platform {
using Sha256=std::array<std::byte,32>;
[[nodiscard]] core::Result<Sha256> sha256(std::span<const std::byte>,const core::CancellationToken&)noexcept;
}
