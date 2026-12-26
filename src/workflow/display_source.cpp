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
display::Diagnostic display_log(const diagnostics::LogSummary& r)noexcept{
    using S=diagnostics::InputStatus;using D=display::LogState;
    if(r.status!=S::complete&&r.status!=S::incomplete)return {};
    return {r.status==S::complete?D::complete:D::incomplete,r.lines,r.boot_markers,r.panic_markers,r.malformed_lines};
}
display::CrashSummary display_crash(const diagnostics::DumpSummary& r)noexcept{
    using S=diagnostics::DumpStatus;using D=display::CrashState;
    D state=D::unsupported;
    switch(r.status){
    case S::empty:state=D::empty;break;
    case S::too_large:state=D::too_large;break;
    case S::unsupported:break;
    case S::malformed:state=D::malformed;break;
    case S::checksum_mismatch:state=D::checksum_mismatch;break;
    case S::cancelled:state=D::cancelled;break;
    case S::elf32_riscv_structure_only:state=D::elf;break;
    case S::esp_idf_crc32_structure_only:state=D::crc32;break;
    case S::esp_idf_sha256_structure_only:state=D::sha256;break;
    default:return {};
    }
    const display::CrashSummary result{state,r.load_segments,r.note_segments,r.notes,r.load_file_bytes,
        r.elf_bytes,r.padding_bytes,r.declared_bytes};
    return display::crash_valid(result)?result:display::CrashSummary{D::malformed};
}
display::ReportSummary display_report(const reporting::Snapshot& r)noexcept{
    using S=reporting::Storage;using D=display::ReportState;
    D state=D::unknown;
    switch(r.storage()){
    case S::blocked:state=D::blocked;break;
    case S::interrupted:state=D::interrupted;break;
    case S::flash_verified:state=D::flash_verified;break;
    case S::no_write_verified:state=D::no_write_verified;break;
    default:break;
    }
    using B=reporting::Boot;
    const auto boot=r.boot()==B::observed?display::Boot::observed:r.boot()==B::not_tested?display::Boot::not_tested:display::Boot::unknown;
    using J=reporting::JournalState;using DJ=display::JournalState;
    DJ journal=DJ::not_supplied;
    switch(r.journal_state()){
    case J::unreadable:journal=DJ::unreadable;break;
    case J::incomplete:journal=DJ::incomplete;break;
    case J::complete:journal=DJ::complete;break;
    default:break;
    }
    return {state,boot,journal,r.planned_steps(),r.verified_steps(),r.pending_intent()};
}
}
