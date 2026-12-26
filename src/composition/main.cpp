#include <thermion/ui/window.hpp>
#include <thermion/package/intake.hpp>
#include <thermion/platform/sha256.hpp>
#include <thermion/diagnostics/read_only.hpp>
#include <thermion/workflow/display_source.hpp>
#include <thread>
namespace {
namespace ui=thermion::ui;
namespace core=thermion::core;
namespace pkg=thermion::package;
namespace intake=thermion::platform::intake;
namespace p=thermion::presentation;
namespace d=p::d;
// No native port, reset, journal writer, backup vault, transport or mutation
// provider is constructed. Public preview has no embedded firmware bytes.
bool self_test()noexcept{
    auto source=core::CancellationSource::create();if(!source)return false;
    const auto token=source->token();
    constexpr std::string_view abc="abc",expected="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const auto digest=thermion::platform::sha256(std::as_bytes(std::span(abc.data(),abc.size())),token);
    if(!digest)return false;
    constexpr std::string_view hex="0123456789abcdef";
    for(std::size_t i=0;i<digest->size();++i){const auto n=std::to_integer<unsigned>((*digest)[i]);if(hex[n>>4]!=expected[2*i]||hex[n&15]!=expected[2*i+1])return false;}
    if(core::add<std::uint32_t>(std::numeric_limits<std::uint32_t>::max(),1u))return false;
    std::uint64_t end=0,total=0;std::size_t roles=0;
    for(const auto& item:pkg::factory_catalog()){
        if(static_cast<std::size_t>(item.role)!=roles++||item.offset<end||item.length==0||item.sha256.size()!=64)return false;
        end=static_cast<std::uint64_t>(item.offset)+item.length;if(end>d::geometry)return false;total+=item.length;
    }
    if(roles!=pkg::role_count||total!=pkg::payload_bytes)return false;
    const auto rejected=pkg::stage_factory("",{},token);
    if(rejected||rejected.error()!=pkg::Error::manifest)return false;
    p::Model model;d::Frame frame{};frame.operation=1;frame.generation=1;frame.sequence=1;
    if(model.ingest(frame)!=p::Update::accepted||!model.view().available||model.view().review_request||model.view().cancel_request)return false;
    ++frame.sequence;frame.phase=d::Phase::writing;
    if(model.ingest(frame)!=p::Update::rejected||!model.view().stream_error)return false;
    if(!source->request_cancel()||!token.cancelled()||thermion::platform::sha256(std::as_bytes(std::span(abc.data(),abc.size())),token))return false;
    return true;
}
ui::IntakeOutcome inspect(const intake::Selection& selection,const core::CancellationToken& token)noexcept{
    using O=ui::IntakeOutcome;
    if(token.cancelled())return O::cancelled;
    // Preview accepts only the five-role factory catalog. Keep the generic
    // M02 capture contract intact, but reject impossible sizes on the same
    // validated file handle, before allocating or reading payload bytes.
    std::size_t largest=0;
    for(const auto& item:pkg::factory_catalog())if(item.length>largest)largest=item.length;
    auto captured=intake::capture(selection,token,{largest,pkg::payload_bytes+pkg::manifest_cap});
    if(!captured)return token.cancelled()?O::cancelled:O::capture_rejected;
    auto staged=pkg::stage_capture(*captured,token);
    if(!staged)return token.cancelled()?O::cancelled:O::catalog_rejected;
    if(!staged->recheck(token))return token.cancelled()?O::cancelled:O::catalog_rejected;
    // No retained payload, no package authority, no plan creation.
    return token.cancelled()?O::cancelled:O::content_match;
}
// Local capture and explicit profile only; publish aggregate, never raw bytes.
d::CrashSummary inspect_crash(const ui::CrashJob& job,const core::CancellationToken& token)noexcept{
    using P=thermion::diagnostics::DumpProfile;using C=d::CrashState;
    if(token.cancelled())return {C::cancelled};
    P profile;
    switch(job.profile){
    case ui::CrashProfile::elf32_riscv:profile=P::elf32_riscv;break;
    case ui::CrashProfile::esp_idf_v535_crc32:profile=P::esp_idf_v535_crc32;break;
    case ui::CrashProfile::esp_idf_v535_sha256:profile=P::esp_idf_v535_sha256;break;
    default:return {C::unsupported};
    }
    auto bytes=intake::capture_crash_file(job.path,token);
    if(!bytes){
        if(token.cancelled()||bytes.error()==intake::Error::cancelled)return {C::cancelled};
        if(bytes.error()==intake::Error::size)return {C::too_large};
        return {C::unsupported};
    }
    const auto summary=thermion::diagnostics::summarize_crash_dump(*bytes,profile,token);
    return token.cancelled()?d::CrashSummary{C::cancelled}:thermion::workflow::display_crash(summary);
}
class Worker final:public ui::Requests{
    std::optional<core::CancellationSource> source_;
    std::thread thread_;
    ui::IntakeOutcome result_{ui::IntakeOutcome::unavailable};
    std::uint64_t ticket_{};
    bool crash_{};d::CrashSummary crash_result_{};
public:
    Worker()=default;Worker(const Worker&)=delete;Worker& operator=(const Worker&)=delete;
    ~Worker(){discard();}
    // UI-thread shutdown only. Never publish a result from an abandoned loop.
    void discard()noexcept{
        cancel();if(thread_.joinable())thread_.join();
        source_.reset();ticket_=0;crash_=false;
    }
    void cancel()noexcept{if(source_)(void)source_->request_cancel();}
    void request(ui::Request r)noexcept override{if(r==ui::Request::cancel)cancel();}
    [[nodiscard]] bool active()const noexcept{return thread_.joinable();}
    [[nodiscard]] HANDLE handle()noexcept{return thread_.native_handle();}
    void start(ui::Window& window,ui::ImportJob job)noexcept{
        if(active())return;
        auto source=core::CancellationSource::create();
        if(!source){(void)window.finish_import(job.ticket,ui::IntakeOutcome::unavailable);return;}
        source_.emplace(std::move(*source));ticket_=job.ticket;crash_=false;
        try{
            thread_=std::thread([this,selection=std::move(job.selection),token=source_->token()]()noexcept{result_=inspect(selection,token);});
        }catch(...){
            source_.reset();(void)window.finish_import(ticket_,ui::IntakeOutcome::unavailable);ticket_=0;
        }
    }
    void start(ui::Window& window,ui::CrashJob job)noexcept{
        if(active())return;
        auto source=core::CancellationSource::create();
        if(!source){(void)window.finish_crash(job.ticket,{d::CrashState::unsupported});return;}
        source_.emplace(std::move(*source));ticket_=job.ticket;crash_=true;
        try{
            thread_=std::thread([this,job=std::move(job),token=source_->token()]()noexcept{crash_result_=inspect_crash(job,token);});
        }catch(...){
            source_.reset();(void)window.finish_crash(ticket_,{d::CrashState::unsupported});ticket_=0;crash_=false;
        }
    }
    void complete(ui::Window& window)noexcept{
        if(!active())return;
        thread_.join(); // only after Windows reports the thread handle signalled
        const bool cancelled=source_->token().cancelled();
        const auto outcome=cancelled?ui::IntakeOutcome::cancelled:result_;
        const auto summary=cancelled?d::CrashSummary{d::CrashState::cancelled}:crash_result_;
        source_.reset();const auto ticket=std::exchange(ticket_,0);const bool crash=std::exchange(crash_,false);
        if(window.handle()){
            if(crash)(void)window.finish_crash(ticket,summary);
            else (void)window.finish_import(ticket,outcome);
        }
    }
};
int run(int show)noexcept{
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||!self_test()){
        MessageBoxW(nullptr,L"Startup self-test failed. No device access.\nBaşlangıç testi başarısız. Cihaz erişimi yok.",L"THERMION Offline Preview",MB_OK|MB_ICONERROR);return 2;
    }
    Worker worker;
    auto window=ui::Window::create(worker,false,true);if(!window)return 3;
    d::Frame initial{};initial.operation=1;initial.generation=1;initial.sequence=1;
    // No device enumeration: unknown is truthful, not disconnected.
    if(window->ingest(initial)!=p::Update::accepted)return 4;
    ShowWindow(window->handle(),show);UpdateWindow(window->handle());
    bool quit=false;int exit_code=0;
    while(window->handle()&&!quit){
        // Bounded drain prevents an endlessly busy input queue from starving
        // completion. Wait on the actual thread handle plus the message queue.
        MSG msg{};
        for(unsigned n=0;n<64&&window->handle()&&PeekMessageW(&msg,nullptr,0,0,PM_REMOVE);++n){
            if(msg.message==WM_QUIT){quit=true;break;}
            if(!window->dialog_message(msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}
        }
        if(!window->handle()||quit)break;
        if(worker.active()){
            const auto ready=WaitForSingleObject(worker.handle(),0);
            if(ready==WAIT_FAILED){exit_code=5;break;}
            if(ready==WAIT_OBJECT_0)worker.complete(*window);
        }
        if(!window->handle())break;
        if(!worker.active()){
            if(auto job=window->take_import())worker.start(*window,std::move(*job));
            else if(auto diagnostic_job=window->take_crash())worker.start(*window,std::move(*diagnostic_job));
        }
        if(!window->handle())break;
        const DWORD count=worker.active()?1u:0u;HANDLE handle=count?worker.handle():nullptr;
        const auto wait=MsgWaitForMultipleObjectsEx(count,count?&handle:nullptr,INFINITE,QS_ALLINPUT,MWMO_INPUTAVAILABLE);
        if(wait==WAIT_FAILED){exit_code=5;break;}
        if(count&&wait==WAIT_OBJECT_0)worker.complete(*window);
    }
    // Cancellation is cooperative; native synchronous disk I/O may delay
    // completion. No detach, termination, or stale completion publication.
    // Settle the thread before the window/mailbox is destroyed, including
    // WM_QUIT and wait failure. Do not publish abandoned results.
    worker.discard();
    return exit_code;
}
}
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int show){return run(show);}
