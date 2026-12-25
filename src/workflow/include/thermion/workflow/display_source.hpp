#pragma once
// Coordinator-side pure projection; M18 consumes display.hpp only.
#include <thermion/workflow/display.hpp>
#include <thermion/planner/planner.hpp>
#include <thermion/policy/permit.hpp>
namespace thermion::workflow {
[[nodiscard]] core::Result<display::FlashMap> display_plan(const planner::Plan&)noexcept;
[[nodiscard]] core::Result<display::Phase> display_phase(policy::State)noexcept;
}
