#pragma once
#include <thermion/package/intake.hpp>
namespace thermion::package::detail {
// Generic private comparison returns bytes only, never a Staged factory identity.
[[nodiscard]] Result<std::vector<std::byte>> stage_catalog(std::string_view,std::string_view,
    std::span<const Identity,role_count>,std::span<const Input>,const core::CancellationToken&)noexcept;
}
