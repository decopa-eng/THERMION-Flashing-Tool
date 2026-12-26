#include <thermion/presentation/view.hpp>
#include <cstdlib>
#include <iostream>
namespace p=thermion::presentation;
namespace d=thermion::workflow::display;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
d::Frame initial(std::uint64_t op=1,std::uint64_t gen=1){d::Frame f{};f.operation=op;f.generation=gen;f.sequence=1;return f;}
void next(d::Frame& f,d::Phase phase){++f.sequence;f.phase=phase;}
void plan(d::Frame& f){f.map.known=true;f.map.marks.fill(d::Mark::expected_retained);f.map.marks[16]=d::Mark::planned_write;f.reconciled=0;}
void advance(p::Model& m,d::Frame& f,d::Phase phase){next(f,phase);CHECK(m.ingest(f)==p::Update::accepted);}
void approach_plan(p::Model& m,d::Frame& f){
    for(auto phase:{d::Phase::import_review,d::Phase::passive,d::Phase::isolation,d::Phase::inspection})advance(m,f,phase);
    next(f,d::Phase::plan_review);plan(f);
}
void approach_write(p::Model& m,d::Frame& f){
    advance(m,f,d::Phase::backup);advance(m,f,d::Phase::armed);next(f,d::Phase::writing);
}
int main(){
    unsigned resources=0;
    for(auto l:{p::Language::en,p::Language::tr}){
        for(unsigned n=0;n<static_cast<unsigned>(d::Phase::count);++n){auto s=p::label(l,static_cast<d::Phase>(n));CHECK(!s.visible.empty()&&s.visible==s.accessible);++resources;}
        for(unsigned n=0;n<static_cast<unsigned>(p::Help::count);++n){auto s=p::help(l,static_cast<p::Help>(n));CHECK(!s.visible.empty()&&s.visible==s.accessible);++resources;}
        for(unsigned n=0;n<3;++n){CHECK(!p::fact(l,static_cast<d::Fact>(n)).accessible.empty()&&!p::mark(l,static_cast<d::Mark>(n)).accessible.empty());resources+=2;}
    }
    CHECK(p::label(p::Language::en,d::Phase::idle).visible!=p::label(p::Language::tr,d::Phase::idle).visible);
    p::Model m;CHECK(!m.view().available&&!m.view().planned&&!m.view().bytes_per_second);
    auto f=initial();CHECK(m.ingest(f)==p::Update::accepted);
    approach_plan(m,f);
    unsigned combos=0;
    for(unsigned mask=0;mask<81;++mask){
        p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);approach_plan(q,z);
        unsigned n=mask;for(auto v:{&z.connected,&z.package_trusted,&z.isolated,&z.preflight}){*v=static_cast<d::Fact>(n%3);n/=3;}
        CHECK(q.ingest(z)==p::Update::accepted);
        auto a=q.view();CHECK(a.review_request==(mask==80));
        CHECK(q.preferences(p::Mode::expert,p::Language::tr));auto b=q.view();
        CHECK(a.review_request==b.review_request&&a.cancel_request==b.cancel_request&&a.map==b.map&&a.storage==b.storage);++combos;
    }
    f.connected=f.package_trusted=f.isolated=f.preflight=d::Fact::yes;
    CHECK(m.ingest(f)==p::Update::accepted&&m.view().review_request&&m.view().planned==std::uint32_t{1});
    approach_write(m,f);f.transfer=d::Transfer{100,1000};CHECK(m.ingest(f)==p::Update::accepted&&!m.view().bytes_per_second&&m.view().cancel_request);
    ++f.sequence;f.transfer=d::Transfer{300,1500};CHECK(m.ingest(f)==p::Update::accepted&&m.view().bytes_per_second==std::uint64_t{400});
    ++f.sequence;f.transfer.reset();CHECK(m.ingest(f)==p::Update::accepted&&!m.view().transferred&&!m.view().bytes_per_second);
    next(f,d::Phase::verifying);f.reconciled=1;CHECK(m.ingest(f)==p::Update::accepted);
    next(f,d::Phase::flash_verified);f.storage=d::Storage::flash_verified;CHECK(m.ingest(f)==p::Update::accepted);
    next(f,d::Phase::boot_review);CHECK(m.ingest(f)==p::Update::accepted);
    next(f,d::Phase::boot_observing);CHECK(m.ingest(f)==p::Update::accepted);
    auto old=f;f.generation=2;f.sequence=1;f.phase=d::Phase::boot_observed;f.boot=d::Boot::observed;
    CHECK(m.ingest(f)==p::Update::accepted&&m.view().storage==d::Storage::flash_verified&&m.timeline().size()==14);
    CHECK(m.ingest(old)==p::Update::stale);
    next(f,d::Phase::complete);CHECK(m.ingest(f)==p::Update::accepted);
    auto n=initial(2,3);CHECK(m.ingest(n)==p::Update::accepted&&m.timeline().size()==1&&!m.view().planned);
    unsigned faults=0;
    for(unsigned k=0;k<12;++k){
        p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);approach_plan(q,z);CHECK(q.ingest(z)==p::Update::accepted);
        next(z,d::Phase::backup);
        switch(k){
        case 0:++z.sequence;break;case 1:++z.operation;break;case 2:z.map.marks[496]=d::Mark::planned_write;break;
        case 3:z.map.marks[17]=d::Mark::planned_write;break;case 4:z.reconciled=2;break;case 5:z.storage=d::Storage::flash_verified;break;
        case 6:z.boot=d::Boot::observed;break;case 7:z.phase=static_cast<d::Phase>(255);break;case 8:z.preflight=static_cast<d::Fact>(255);break;
        case 9:z.transfer=d::Transfer{100000000,0};break;case 10:z.map.known=false;break;default:z.generation=2;z.sequence=1;break;
        }
        CHECK(q.ingest(z)==p::Update::rejected&&q.view().stream_error&&!q.view().available&&!q.view().review_request&&!q.view().cancel_request);
        auto fresh=initial(3,3);CHECK(q.ingest(fresh)==p::Update::rejected);fresh.prior_retired=d::Fact::yes;CHECK(q.ingest(fresh)==p::Update::accepted&&!q.view().stream_error);++faults;
    }
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);approach_plan(q,z);CHECK(q.ingest(z)==p::Update::accepted);approach_write(q,z);z.transfer=d::Transfer{10,1};CHECK(q.ingest(z)==p::Update::accepted);++z.sequence;z.transfer=d::Transfer{9,2};CHECK(q.ingest(z)==p::Update::rejected&&q.view().cancel_request);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);for(std::size_t i=1;i<p::timeline_cap;++i){next(z,i%2?d::Phase::offline:d::Phase::idle);CHECK(q.ingest(z)==p::Update::accepted);}next(z,d::Phase::idle);CHECK(q.ingest(z)==p::Update::rejected);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);
    next(z,d::Phase::writing);plan(z);CHECK(q.ingest(z)==p::Update::rejected);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);approach_plan(q,z);CHECK(q.ingest(z)==p::Update::accepted);
    approach_write(q,z);CHECK(q.ingest(z)==p::Update::accepted);next(z,d::Phase::plan_review);CHECK(q.ingest(z)==p::Update::rejected&&q.view().cancel_request);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);
    CHECK(q.ingest(z)==p::Update::stale);z.connected=d::Fact::yes;
    CHECK(q.ingest(z)==p::Update::rejected&&q.view().stream_error);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);z.sequence=0;
    CHECK(q.ingest(z)==p::Update::rejected);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);approach_plan(q,z);
    z.map.marks.fill(d::Mark::expected_retained);CHECK(q.ingest(z)==p::Update::accepted);
    advance(q,z,d::Phase::backup);next(z,d::Phase::no_write_verified);z.storage=d::Storage::no_write_verified;
    CHECK(q.ingest(z)==p::Update::accepted&&q.view().planned==std::uint32_t{0}&&q.view().boot==d::Boot::not_tested);
    advance(q,z,d::Phase::complete);}
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);
    for(auto phase:{d::Phase::passive,d::Phase::isolation,d::Phase::inspection})advance(q,z,phase);
    next(z,d::Phase::dry_run);plan(z);CHECK(q.ingest(z)==p::Update::accepted);
    next(z,d::Phase::idle);z.map={};z.reconciled.reset();CHECK(q.ingest(z)==p::Update::accepted&&!q.view().planned);}
    // Integrated summaries are bounded, cannot create storage or boot success,
    // and a retired outcome cannot be silently replaced in the same operation.
    unsigned summary_denials=0;
    for(unsigned summary_case=0;summary_case<8;++summary_case){
        p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);++z.sequence;
        switch(summary_case){
        case 0:z.diagnostic=d::Diagnostic{d::LogState::complete,1,2,0,0};break;
        case 1:z.diagnostic=d::Diagnostic{d::LogState::complete,2,1,1,1};break;
        case 2:z.diagnostic=d::Diagnostic{d::LogState::unavailable,1,0,0,0};break;
        case 3:z.report=d::ReportSummary{d::ReportState::flash_verified,d::Boot::not_tested,d::JournalState::complete,1,1,false};break;
        case 4:z.report=d::ReportSummary{d::ReportState::blocked,d::Boot::not_tested,d::JournalState::incomplete,1,0,true};break;
        case 5:z.report=d::ReportSummary{d::ReportState::blocked,d::Boot::observed,d::JournalState::not_supplied,0,0,false};break;
        case 6:z.report=d::ReportSummary{d::ReportState::interrupted,d::Boot::not_tested,d::JournalState::incomplete,1,0,true};break;
        default:z.report=d::ReportSummary{d::ReportState::unknown,d::Boot::unknown,d::JournalState::complete,1,0,false};break;
        }
        CHECK(q.ingest(z)==p::Update::rejected&&q.view().stream_error);++summary_denials;
    }
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);++z.sequence;
    z.report=d::ReportSummary{d::ReportState::blocked,d::Boot::not_tested,d::JournalState::not_supplied,0,0,false};
    CHECK(q.ingest(z)==p::Update::accepted&&q.view().guidance==p::Help::inspect_history);
    ++z.sequence;z.report.reset();CHECK(q.ingest(z)==p::Update::rejected);++summary_denials;}
    using C=d::CrashState;
    const d::CrashSummary summary{C::elf,1,1,1,4,140,0,140};
    unsigned crash_positive=0,crash_denials=0;
    for(const auto result:{summary,d::CrashSummary{C::crc32,1,1,1,4,140,28,196},
         d::CrashSummary{C::sha256,1,1,1,4,140,28,224},d::CrashSummary{C::cancelled}}){
        p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);
        next(z,d::Phase::offline);z.crash=result;
        CHECK(q.ingest(z)==p::Update::accepted&&q.view().crash==z.crash&&!q.view().review_request&&!q.view().cancel_request);
        CHECK(q.ingest(z)==p::Update::stale);
        next(z,d::Phase::idle);z.crash.reset();CHECK(q.ingest(z)==p::Update::accepted&&!q.view().crash);++crash_positive;
    }
    for(unsigned i=0;i<12;++i){
        p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);
        next(z,d::Phase::offline);z.crash=summary;
        switch(i){
        case 0:z.crash->state=static_cast<C>(255);break;
        case 1:z.crash->state=C::cancelled;break;
        case 2:z.crash->load_segments=0;break;
        case 3:z.crash->note_segments=128;break;
        case 4:z.crash->notes=4097;break;
        case 5:z.crash->notes=0;break;
        case 6:z.crash->elf_bytes=100;break;
        case 7:z.crash->declared_bytes=141;break;
        case 8:z.crash->padding_bytes=1;break;
        case 9:z.phase=d::Phase::idle;break;
        case 10:z.transfer=d::Transfer{0,0};break;
        default:z.crash->state=C::sha256;break;
        }
        CHECK(q.ingest(z)==p::Update::rejected&&q.view().stream_error&&!q.view().crash&&!q.view().review_request);++crash_denials;
    }
    {p::Model q;auto z=initial();CHECK(q.ingest(z)==p::Update::accepted);next(z,d::Phase::offline);z.crash=summary;
     CHECK(q.ingest(z)==p::Update::accepted);++z.sequence;z.crash.reset();
     CHECK(q.ingest(z)==p::Update::rejected&&!q.view().crash);++crash_denials;}
    std::cout<<"F044_PRESENTATION_PASS positive="<<crash_positive<<" denials="<<crash_denials<<" no_authority=1\n";
    CHECK(!m.preferences(static_cast<p::Mode>(255),p::Language::en));
    std::cout<<"P05_03_PRESENTATION_PASS resources="<<resources<<" mode_combinations="<<combos<<" invalid_frames="<<faults<<" timeline_cap="<<p::timeline_cap<<" no_authority=1 duplicate_conflict=1 zero_sequence=1 no_write=1 dry_run_close=1 summary_denials="<<summary_denials<<"\n";
}
