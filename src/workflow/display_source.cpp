#include <thermion/workflow/display_source.hpp>
namespace thermion::workflow {
core::Result<display::FlashMap> display_plan(const planner::Plan& p)noexcept{
    if(!p.valid())return std::unexpected(core::Error::invalid_argument);
    display::FlashMap m{};m.known=true;m.marks.fill(display::Mark::expected_retained);
    for(const auto& b:p.blocks()){
        if(b.bytes!=display::sector_bytes||b.offset%display::sector_bytes||
           !core::ByteRange::make(b.offset,b.bytes,display::geometry)||b.offset>=0x1f0000||
           m.marks[b.offset/display::sector_bytes]==display::Mark::planned_write)
            return std::unexpected(core::Error::invalid_argument);
        m.marks[b.offset/display::sector_bytes]=display::Mark::planned_write;
    }
    return m;
}
core::Result<display::Phase> display_phase(policy::State s)noexcept{
    using S=policy::State;using P=display::Phase;
    switch(s){
    case S::IDLE:return P::idle;
    case S::OFFLINE_INSPECT:return P::offline;
    case S::IMPORT_REVIEW:return P::import_review;
    case S::PASSIVE_DISCOVERY:return P::passive;
    case S::ISOLATION_CONFIRM:return P::isolation;
    case S::SESSION_INSPECT:return P::inspection;
    case S::READ_ONLY_RESULT:return P::read_only;
    case S::DRY_RUN_RESULT:return P::dry_run;
    case S::PLAN_REVIEW:return P::plan_review;
    case S::BACKUP:return P::backup;
    case S::ARMED:return P::armed;
    case S::WRITING:return P::writing;
    case S::VERIFYING:return P::verifying;
    case S::FLASH_VERIFIED:return P::flash_verified;
    case S::NO_WRITE_VERIFIED:return P::no_write_verified;
    case S::BOOT_REVIEW:return P::boot_review;
    case S::BOOT_OBSERVING:return P::boot_observing;
    case S::BOOT_OBSERVED:return P::boot_observed;
    case S::COMPLETE:return P::complete;
    case S::BLOCKED:return P::blocked;
    case S::RECOVERY_REQUIRED:return P::recovery_required;
    default:return std::unexpected(core::Error::invalid_argument);
    }
}
namespace display {
bool transition_allowed(Phase from,Phase to)noexcept{
    if(from>=Phase::count||to>=Phase::count)return false;
    if(from==to)return true;
    for(const auto& edge:policy::edges()){
        const auto a=display_phase(edge.from),b=display_phase(edge.to);
        if(a&&b&&*a==from&&*b==to)return true;
    }
    return false;
}
}
}
