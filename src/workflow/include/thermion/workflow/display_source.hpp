#pragma once
// Coordinator-side pure projection; M18 consumes display.hpp only.
#include <thermion/workflow/display.hpp>
#include <thermion/planner/planner.hpp>
#include <thermion/policy/permit.hpp>
#include <thermion/diagnostics/read_only.hpp>
#include <thermion/reporting/report.hpp>
namespace thermion::workflow {
[[nodiscard]] core::Result<display::FlashMap> display_plan(const planner::Plan&)noexcept;
[[nodiscard]] core::Result<display::Phase> display_phase(policy::State)noexcept;
[[nodiscard]] display::Diagnostic display_log(const diagnostics::LogSummary&)noexcept;
[[nodiscard]] display::CrashSummary display_crash(const diagnostics::DumpSummary&)noexcept;
[[nodiscard]] display::ReportSummary display_report(const reporting::Snapshot&)noexcept;
}
