#pragma once
#include <thermion/planner/planner.hpp>
#include <thermion/policy/permit.hpp>
namespace thermion::executor {
enum class Outcome { blocked,recovery_required,verified };
struct Report {Outcome outcome{Outcome::blocked};std::uint32_t steps{},commands{},retries{};};
struct PlanIdentity {policy::Digest before{},after{},plan{};};
[[nodiscard]] core::Result<PlanIdentity> identify(const planner::Plan&,const core::CancellationToken&)noexcept;
}
