#pragma once
// Test-only integration, included after existing Operation/Bridge fixtures.
// Clock sampling reads actual policy state; no production observer or command.
#include <thermion/presentation/view.hpp>
#include <thermion/reporting/report.hpp>
#include <thermion/diagnostics/read_only.hpp>
#ifdef _WIN32
#include <thermion/ui/window.hpp>
#include <ole2.h>
#include <filesystem>
#include <fstream>
#endif
namespace integrated {
namespace d=w::display;
namespace pr=thermion::presentation;
namespace r=thermion::reporting;
namespace diag=thermion::diagnostics;
#ifdef _WIN32
namespace ui=thermion::ui;
struct Requests final:ui::Requests{
    unsigned reviews{},cancels{};
    void request(ui::Request value)noexcept override{if(value==ui::Request::review)++reviews;else ++cancels;}
};
void click(HWND h,int id){SendMessageW(h,WM_COMMAND,MAKEWPARAM(id,BN_CLICKED),reinterpret_cast<LPARAM>(GetDlgItem(h,id)));}
std::wstring native_text(HWND h){
    wchar_t buf[8192]{};const auto n=GetWindowTextW(GetDlgItem(h,ui::status_id),buf,static_cast<int>(std::size(buf)));
    CHECK(n>0);return std::wstring(buf,static_cast<std::size_t>(n));
}
#endif
struct Projection {
    Operation& op;pr::Model model;d::Frame frame{};
    unsigned frames{},languages{},phase_changes{};bool turkish{};
#ifdef _WIN32
    Requests requests;std::unique_ptr<ui::Window> window;
#endif
    explicit Projection(Operation& o,bool tr):op(o),turkish(tr){
        CHECK(model.preferences(tr?pr::Mode::expert:pr::Mode::basic,tr?pr::Language::tr:pr::Language::en));
#ifdef _WIN32
        window=ui::Window::create(requests,true);CHECK(window&&window->drop_registered());
        ShowWindow(window->handle(),SW_SHOWNOACTIVATE);
        if(tr){click(window->handle(),ui::language_id);click(window->handle(),ui::mode_id);}
#endif
        frame.operation=op.bound.operation;frame.generation=op.bound.generation;
        publish();op.clock.context=this;op.clock.sample=[](void* ctx)noexcept{static_cast<Projection*>(ctx)->sample();};
    }
    ~Projection(){op.clock.sample=nullptr;op.clock.context=nullptr;}
    void publish()noexcept{
        ++frame.sequence;CHECK(model.ingest(frame)==pr::Update::accepted);
        const auto v=model.view();CHECK(v.available&&!v.stream_error&&v.phase==frame.phase&&v.storage==frame.storage&&v.boot==frame.boot);
        CHECK(v.diagnostic==frame.diagnostic&&v.report==frame.report);
        CHECK(!pr::label(v.language,v.phase).visible.empty());
#ifdef _WIN32
        CHECK(window->ingest(frame)==pr::Update::accepted);
        const auto h=window->handle();
        CHECK(IsWindowEnabled(GetDlgItem(h,ui::review_id))==(v.review_request?TRUE:FALSE));
        CHECK(IsWindowEnabled(GetDlgItem(h,ui::cancel_id))==(v.cancel_request?TRUE:FALSE));
        CHECK(IsWindowEnabled(GetDlgItem(h,ui::browse_id))==((v.phase==d::Phase::idle&&!v.report)?TRUE:FALSE));
        const auto details=native_text(h);
        CHECK(details.find(pr::label(v.language,v.phase).visible)!=std::wstring::npos);
        CHECK(details.find(turkish?L"fiziksel kabul yok":L"no physical acceptance")!=std::wstring::npos);
        CHECK(details.find(L"SECRET")==std::wstring::npos);
        if(frame.report)CHECK(details.find(turkish?L"Rapor (model)":L"Report (model)")!=std::wstring::npos);
        if(frame.diagnostic)CHECK(details.find(turkish?L"Tanılama (model)":L"Diagnostics (model)")!=std::wstring::npos);
        CHECK(RedrawWindow(h,nullptr,nullptr,RDW_INVALIDATE|RDW_UPDATENOW));
#endif
        ++frames;
    }
    void sample()noexcept{
        const auto phase=w::display_phase(op.policy->state());CHECK(phase);
        if(*phase==frame.phase)return;
        using P=d::Phase;
        frame.phase=*phase;++phase_changes;
        if(*phase==P::inspection){
            // These are synthetic qualified fixture observations, never real device facts.
            frame.connected=frame.package_trusted=frame.isolated=frame.preflight=d::Fact::yes;
        }
        if(*phase==P::plan_review){
            auto map=w::display_plan(*op.plan);CHECK(map);frame.map=*map;frame.reconciled=0;
        }
        if(frame.map.known)frame.reconciled=op.policy->completed_steps();
        if(op.policy->storage()==p::Storage::flash_verified)frame.storage=d::Storage::flash_verified;
        else if(op.policy->storage()==p::Storage::no_write_verified)frame.storage=d::Storage::no_write_verified;
        if(*phase==P::boot_observed){
            CHECK(op.policy->boot_observed());++frame.generation;frame.sequence=0;frame.boot=d::Boot::observed;
        }
        if(*phase==P::recovery_required){frame.connected=d::Fact::unknown;frame.preflight=d::Fact::unknown;}
        publish();
    }
    void report(const r::Snapshot& s,const diag::LogSummary& log)noexcept{
        frame.diagnostic=w::display_log(log);frame.report=w::display_report(s);
        // A failed/uncertain boot is distinct from verified storage.
        if(s.boot()==r::Boot::unknown)frame.boot=d::Boot::unknown;
        publish();
        const auto v=model.view();CHECK(v.report&&v.diagnostic&&!v.review_request&&!v.cancel_request);
        CHECK(!v.bytes_per_second&&!v.transferred);
#ifdef _WIN32
        CHECK(!IsWindowEnabled(GetDlgItem(window->handle(),ui::browse_id)));
        CHECK(requests.reviews==0&&requests.cancels==0);
        const auto h=window->handle();
        for(UINT dpi:{96u,144u,192u}){
            RECT b{100,100,100+MulDiv(780,static_cast<int>(dpi),96),100+MulDiv(620,static_cast<int>(dpi),96)};
            SendMessageW(h,WM_DPICHANGED,MAKEWPARAM(dpi,dpi),reinterpret_cast<LPARAM>(&b));
            CHECK(window->dpi()==dpi);
            RECT client{};CHECK(GetClientRect(h,&client));
            for(int id:{ui::mode_id,ui::language_id,ui::review_id,ui::cancel_id,ui::browse_id,ui::status_id}){
                RECT child{};CHECK(GetWindowRect(GetDlgItem(h,id),&child));MapWindowPoints(nullptr,h,reinterpret_cast<POINT*>(&child),2);
                CHECK(child.left>=0&&child.top>=0&&child.right<=client.right&&child.bottom<=client.bottom);
            }
            CHECK(RedrawWindow(h,nullptr,nullptr,RDW_INVALIDATE|RDW_UPDATENOW));
        }
        BOOL animation=FALSE;const bool reduced=!SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION,0,&animation,0)||!animation;
        SendMessageW(h,WM_SETTINGCHANGE,0,0);CHECK(window->reduced_motion()==reduced);
        CHECK(GetNextDlgTabItem(h,GetDlgItem(h,ui::mode_id),FALSE)==GetDlgItem(h,ui::language_id));
        click(h,ui::language_id);++languages;
        CHECK(native_text(h).find(turkish?L"Report (model)":L"Rapor (model)")!=std::wstring::npos);
        click(h,ui::language_id);++languages;
#endif
    }
};
r::Observation observation(const w::Result& result,std::uint32_t steps)noexcept{
    using S=w::Status;using R=r::Storage;
    R storage=R::unknown;
    switch(result.storage){
    case S::blocked:storage=R::blocked;break;
    case S::recovery_required:storage=R::interrupted;break;
    case S::flash_verified:storage=R::flash_verified;break;
    case S::no_write_verified:storage=R::no_write_verified;break;
    }
    const auto boot=result.boot==w::Boot::observed?r::Boot::observed:result.boot==w::Boot::unknown?r::Boot::unknown:r::Boot::not_tested;
    return {storage,boot,steps};
}
struct Witness final:r::Witness{
    const Operation& op;const w::Result& result;
    Witness(const Operation& a,const w::Result& b):op(a),result(b){}
    bool accept(const r::Identity& identity,const r::Observation& o,const j::Binding* journal)const noexcept override{
        const auto& b=op.bound;
        if(identity!=r::Identity{b.device,b.generation,b.operation}||o!=observation(result,b.steps))return false;
        if(b.steps?(!journal||*journal!=op.oracle->jb):journal!=nullptr)return false;
        if(result.storage==w::Status::flash_verified&&op.policy->storage()!=p::Storage::flash_verified)return false;
        if(result.storage==w::Status::no_write_verified&&op.policy->storage()!=p::Storage::no_write_verified)return false;
        if(result.boot==w::Boot::observed&&!op.policy->boot_observed())return false;
        return true;
    }
};
#ifdef _WIN32
void local_rejection(const c::CancellationToken& token){
    namespace fs=std::filesystem;namespace intake=thermion::platform::intake;
    wchar_t raw[1024]{},full[1024]{};const auto n=GetTempPathW(static_cast<DWORD>(std::size(raw)),raw);CHECK(n>0&&n<std::size(raw));
    const auto len=GetLongPathNameW(raw,full,static_cast<DWORD>(std::size(full)));CHECK(len>0&&len<std::size(full));
    const auto dir=fs::path(full)/(L"thermion-ui-integration-"+std::to_wstring(GetCurrentProcessId()));CHECK(fs::create_directory(dir));
    struct Cleanup{fs::path p;~Cleanup(){std::error_code ec;fs::remove_all(p,ec);}} cleanup{dir};
    const auto file=dir/L"untrusted.bin";{std::ofstream out(file,std::ios::binary);out<<"SYNTHETIC";out.close();CHECK(out);}
    const std::array names{file.wstring()};auto selection=intake::select(names);CHECK(selection);
    const auto capture=intake::capture(*selection,token);CHECK(capture);
    const auto rejected=pkg::stage_capture(*capture,token);CHECK(!rejected&&rejected.error()==pkg::Error::role);
}
#endif
void scenario(unsigned kind,r::History& history,unsigned& frames,unsigned& changes,unsigned& languages){
    Fixture f;auto initial=f.expected;
    const bool writes=kind==0||kind==2||kind==4;
    if(writes)initial[0x10000]=std::byte{0};
    Operation op(initial,f.payload,writes?std::vector<std::uint32_t>{0x10000}:std::vector<std::uint32_t>{});
    Bridge b(op);
    Projection display(op,kind%2!=0);
    if(kind==2){op.dev.fault=Fault::partial;op.dev.fault_at=2;}
    if(kind==3){
#ifdef _WIN32
        local_rejection(op.token);
#endif
        b.preflight_ok=forged_package(f,op.token);CHECK(!b.preflight_ok);
    }
    auto result=run(op,b,op.request());display.sample();
    if(kind==2)CHECK(result.storage==w::Status::recovery_required&&op.dev.calls==2);
    else if(kind==3)CHECK(result.storage==w::Status::blocked&&op.dev.calls==0&&b.runs==0);
    else{
        CHECK(result.storage==(writes?w::Status::flash_verified:w::Status::no_write_verified));
        CHECK(op.dev.bytes==f.expected);
        w::BootApproval approval{op.bound,9999,100000,true,true};
        if(kind==4)b.observe_ok=false;
        const auto end=finish(op,b,(kind==4||kind==5)?&approval:nullptr);
        CHECK(end.storage==result.storage);
        result.boot=end.boot;result.recovery_required=end.recovery_required;display.sample();
        if(kind==4)CHECK(end.boot==w::Boot::unknown&&end.recovery_required);
        else if(kind==5)CHECK(end.boot==w::Boot::observed&&!end.recovery_required);
        else CHECK(end.boot==w::Boot::not_tested&&!end.recovery_required);
    }
    diag::LogMonitor monitor(display.frame.generation);
    const std::string_view log=kind==2?"ESP-ROM:esp32c3-test\nGuru Meditation Error: synthetic\nSECRET\n":"ESP-ROM:esp32c3-test\nSECRET\n";
    CHECK(monitor.feed(display.frame.generation,std::as_bytes(std::span(log.data(),log.size())),op.token)==diag::InputStatus::collecting);
    const auto summary=monitor.finish(display.frame.generation,op.token);
    CHECK(summary.status==diag::InputStatus::complete&&summary.boot_markers==1);
    Witness witness(op,result);const r::JournalSource source{op.oracle->jb,op.journal};
    const auto report=r::project({op.bound.device,op.bound.generation,op.bound.operation},observation(result,op.bound.steps),op.bound.steps?&source:nullptr,witness,op.token);
    CHECK(report&&report->storage()==observation(result,op.bound.steps).storage);
    if(kind==2)CHECK(report->pending_intent()&&report->journal_state()==r::JournalState::incomplete);
    if(kind==0||kind==4)CHECK(report->journal_state()==r::JournalState::complete);
    const auto sequence=history.append(*report);CHECK(sequence);
    const auto entry=history.at(history.size()-1);CHECK(entry);
    const auto json=r::serialize(*entry);CHECK(json&&json->find("SECRET")==std::string::npos&&json->find("\"physical_acceptance\":false")!=std::string::npos);
    display.report(*report,summary);
    CHECK(display.model.view().report->state==w::display_report(*report).state);
    if(kind==2||kind==4)CHECK(display.model.view().guidance==pr::Help::recovery);
    if(kind==3)CHECK(display.model.view().guidance==pr::Help::inspect_history);
    frames+=display.frames;changes+=display.phase_changes;languages+=display.languages;
}
}
void ui_integration(){
#ifdef _WIN32
    CHECK(SUCCEEDED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)));
    const auto prior=SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);CHECK(prior);
#endif
    integrated::r::History history;unsigned frames=0,changes=0,languages=0;
    for(unsigned n=0;n<6;++n)integrated::scenario(n,history,frames,changes,languages);
    CHECK(history.size()==6);
    std::cout<<"P05_07_UI_INTEGRATION_PASS scenarios=6 observed_frames="<<frames<<" actual_phase_changes="<<changes<<" history=6 native_language_switches="<<languages<<" native_device_calls=0\n";
#ifdef _WIN32
    SetThreadDpiAwarenessContext(prior);CoUninitialize();
#endif
}
