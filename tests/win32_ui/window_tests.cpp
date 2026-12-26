#include <thermion/ui/window.hpp>
#include "renderer.hpp"
#include <oleacc.h>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <latch>
#include <thermion/core/core.hpp>
namespace ui=thermion::ui;
namespace p=thermion::presentation;
namespace d=p::d;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
struct Requests final:ui::Requests {
    unsigned reviews{},cancels{};
    thermion::core::CancellationSource* cancellation{};
    void request(ui::Request r)noexcept override{
        if(r==ui::Request::review)++reviews;
        else if(r==ui::Request::cancel){++cancels;if(cancellation)(void)cancellation->request_cancel();}
    }
};
void click(HWND h,int id){SendMessageW(h,WM_COMMAND,MAKEWPARAM(id,BN_CLICKED),reinterpret_cast<LPARAM>(GetDlgItem(h,id)));}
void paint(HWND h){CHECK(RedrawWindow(h,nullptr,nullptr,RDW_INVALIDATE|RDW_UPDATENOW));}
std::wstring text(HWND h){
    wchar_t buf[8192]{};const int n=GetWindowTextW(h,buf,static_cast<int>(std::size(buf)));CHECK(n>0);return std::wstring(buf,static_cast<std::size_t>(n));
}
void name(HWND h,const wchar_t* expected){
    IAccessible* raw=nullptr;
    CHECK(SUCCEEDED(AccessibleObjectFromWindow(h,static_cast<DWORD>(OBJID_CLIENT),__uuidof(IAccessible),reinterpret_cast<void**>(&raw)))&&raw);
    VARIANT self{};self.vt=VT_I4;self.lVal=CHILDID_SELF;BSTR name=nullptr;
    CHECK(SUCCEEDED(raw->get_accName(self,&name))&&name);
    CHECK(std::wstring_view(name,SysStringLen(name))==expected);
    SysFreeString(name);raw->Release();
}
void next(ui::Window& window,d::Frame& f,d::Phase phase){++f.sequence;f.phase=phase;CHECK(window.ingest(f)==p::Update::accepted);}
void layout(HWND h){
    RECT r{};CHECK(GetClientRect(h,&r));RECT previous{};
    for(int id:{ui::mode_id,ui::language_id,ui::review_id,ui::cancel_id,ui::browse_id,ui::crash_id,ui::status_id}){
        RECT child{};HWND c=GetDlgItem(h,id);CHECK(c&&GetWindowRect(c,&child));
        MapWindowPoints(nullptr,h,reinterpret_cast<POINT*>(&child),2);
        CHECK(child.left>=0&&child.top>=0&&child.right<=r.right&&child.bottom<=r.bottom&&child.right>child.left&&child.bottom>child.top);
        if(id!=ui::mode_id&&id!=ui::status_id)CHECK(child.left>=previous.right&&child.top==previous.top);
        previous=child;
    }
}
int main(){
    const auto com=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);CHECK(SUCCEEDED(com));
    const auto prior=SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);CHECK(prior);
    Requests requests;
    auto window=ui::Window::create(requests,true);CHECK(window&&window->handle());
    HWND h=window->handle();ShowWindow(h,SW_SHOWNOACTIVATE);paint(h);layout(h);
    CHECK(AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(h),DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    CHECK(window->stats().paints>0&&window->stats().hardware_attempts==0);
    CHECK(window->stats().d2d_frames+window->stats().gdi_frames>0);
    HIGHCONTRASTW hc{};hc.cbSize=sizeof(hc);
    const bool high_contrast=SystemParametersInfoW(SPI_GETHIGHCONTRAST,static_cast<UINT>(sizeof(hc)),&hc,0)&&(hc.dwFlags&HCF_HIGHCONTRASTON)!=0;
    CHECK(high_contrast?window->stats().brand_frames==0:window->stats().brand_frames>0);
    // Explicit high contrast rendering is decoration-free regardless of OS preference.
    {ui::Renderer contrast(true);const auto dc=GetDC(h);CHECK(dc);
        contrast.draw(h,dc,window->dpi(),p::View{},true);CHECK(contrast.stats.gdi_frames==1&&contrast.stats.brand_frames==0);
        ReleaseDC(h,dc);paint(h);}
    CHECK(window->drop_registered()&&!IsWindowEnabled(GetDlgItem(h,ui::browse_id)));
    CHECK(!IsWindowEnabled(GetDlgItem(h,ui::review_id))&&!IsWindowEnabled(GetDlgItem(h,ui::cancel_id)));
    CHECK((GetWindowLongPtrW(GetDlgItem(h,ui::status_id),GWL_STYLE)&ES_READONLY)!=0);
    name(GetDlgItem(h,ui::mode_id),L"Expert mode");
    CHECK(GetNextDlgTabItem(h,GetDlgItem(h,ui::mode_id),FALSE)==GetDlgItem(h,ui::language_id));
    click(h,ui::language_id);name(GetDlgItem(h,ui::mode_id),L"Uzman modu");
    click(h,ui::mode_id);CHECK(text(GetDlgItem(h,ui::mode_id))==L"Temel mod");
    d::Frame f{};f.operation=1;f.generation=1;f.sequence=1;CHECK(window->ingest(f)==p::Update::accepted);
    CHECK(!IsWindowEnabled(GetDlgItem(h,ui::crash_id))&&!window->submit_crash(ui::CrashProfile::elf32_riscv,L"C:\\safe\\dump.elf"));
    CHECK(IsWindowEnabled(GetDlgItem(h,ui::browse_id)));name(GetDlgItem(h,ui::browse_id),L"Dosya seç");
    paint(h);const auto count=window->stats().paints;CHECK(window->ingest(f)==p::Update::stale&&!GetUpdateRect(h,nullptr,FALSE)&&window->stats().paints==count);
    // Cross-thread feed rejected, no UI/device operation.
    p::Update result=p::Update::accepted;std::thread other([&]{result=window->ingest(f);});other.join();CHECK(result==p::Update::rejected);
    // Descriptive offline result is rendered in both languages and retired on close.
    ++f.sequence;f.phase=d::Phase::offline;
    f.crash=d::CrashSummary{d::CrashState::elf,1,1,1,4,140,0,140};
    CHECK(window->ingest(f)==p::Update::accepted);
    CHECK(text(GetDlgItem(h,ui::status_id)).find(L"yalnızca yapı; arıza nedeni doğrulanmadı")!=std::wstring::npos);
    CHECK(!IsWindowEnabled(GetDlgItem(h,ui::review_id))&&!IsWindowEnabled(GetDlgItem(h,ui::browse_id)));
    click(h,ui::language_id);
    CHECK(text(GetDlgItem(h,ui::status_id)).find(L"structure only; cause not verified")!=std::wstring::npos);
    click(h,ui::language_id);
    f.crash.reset();next(*window,f,d::Phase::idle);
    CHECK(text(GetDlgItem(h,ui::status_id)).find(L"Çökme kaydı (model)")==std::wstring::npos);
    std::cout<<"F044_NATIVE_SUMMARY_PASS languages=2 retired=1 no_authority=1\n";
    for(auto phase:{d::Phase::import_review,d::Phase::passive,d::Phase::isolation,d::Phase::inspection})next(*window,f,phase);
    f.map.known=true;f.map.marks.fill(d::Mark::expected_retained);f.map.marks[16]=d::Mark::planned_write;f.reconciled=0;
    f.connected=f.package_trusted=f.isolated=f.preflight=d::Fact::yes;next(*window,f,d::Phase::plan_review);
    CHECK(IsWindowEnabled(GetDlgItem(h,ui::review_id))&&!IsWindowEnabled(GetDlgItem(h,ui::browse_id)));
    click(h,ui::review_id);CHECK(requests.reviews==1);
    next(*window,f,d::Phase::backup);next(*window,f,d::Phase::armed);next(*window,f,d::Phase::writing);
    CHECK(!IsWindowEnabled(GetDlgItem(h,ui::review_id))&&IsWindowEnabled(GetDlgItem(h,ui::cancel_id)));
    SendMessageW(h,WM_CLOSE,0,0);SendMessageW(h,WM_CLOSE,0,0);CHECK(IsWindow(h)&&requests.cancels==1);
    next(*window,f,d::Phase::recovery_required);
    CHECK(text(GetDlgItem(h,ui::status_id)).find(L"Kurtarma incelemesi gerekli")!=std::wstring::npos);
    for(UINT dpi:{96u,144u,192u}){
        RECT r{0,0,MulDiv(760,static_cast<int>(dpi),96),MulDiv(550,static_cast<int>(dpi),96)};
        CHECK(AdjustWindowRectExForDpi(&r,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,FALSE,WS_EX_CONTROLPARENT,dpi));
        OffsetRect(&r,100-r.left,100-r.top);
        SendMessageW(h,WM_DPICHANGED,MAKEWPARAM(dpi,dpi),reinterpret_cast<LPARAM>(&r));
        CHECK(window->dpi()==dpi);layout(h);paint(h);
    }
    const auto before=window->stats();
    SendMessageW(h,WM_DISPLAYCHANGE,0,0);paint(h);const auto after=window->stats();
    CHECK(after.paints>before.paints);if(before.d2d_frames)CHECK(after.discards>before.discards);
    ui::Renderer loss(true);CHECK(!loss.result(D2DERR_RECREATE_TARGET)&&loss.stats.losses==1);CHECK(loss.result(S_OK));
    // No animation/timer is installed; OS preference read, no changes to it.
    BOOL animation=FALSE;const bool reduced=!SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION,0,&animation,0)||!animation;
    SendMessageW(h,WM_SETTINGCHANGE,0,0);CHECK(window->reduced_motion()==reduced);
    SendMessageW(h,WM_CLOSE,0,0);CHECK(!window->handle());
    auto automatic=ui::Window::create(requests,false);CHECK(automatic&&automatic->handle());ShowWindow(automatic->handle(),SW_SHOWNOACTIVATE);paint(automatic->handle());
    const auto a=automatic->stats();CHECK(a.d2d_frames+a.gdi_frames>0);
    CHECK(high_contrast?a.brand_frames==0:a.brand_frames>0);
    std::cout<<"BRAND_NATIVE_DRAW_PASS high_contrast="<<high_contrast<<" software_brand_frames="<<after.brand_frames<<" auto_brand_frames="<<a.brand_frames<<" explicit_high_contrast_denial=1\n";
    std::cout<<"P05_04_NATIVE_UI_PASS dpi_cases=3 accessible_names=3 close_denials=2 idle_redraw=0 injected_device_loss=1 software_frames="<<after.software_frames<<" fallback_frames="<<after.gdi_frames<<" hardware_attempts="<<a.hardware_attempts<<" auto_software_attempts="<<a.software_attempts<<" auto_hardware_frames="<<a.hardware_frames<<" auto_software_frames="<<a.software_frames<<" auto_gdi_frames="<<a.gdi_frames<<" native_device_calls=0\n";
    automatic.reset();window.reset();
    auto offline=ui::Window::create(requests,true,true);CHECK(offline&&offline->handle());
    d::Frame initial{};initial.operation=1;initial.generation=1;initial.sequence=1;initial.connected=d::Fact::no;initial.preflight=d::Fact::no;
    CHECK(offline->ingest(initial)==p::Update::accepted);
    CHECK(text(GetDlgItem(offline->handle(),ui::status_id)).find(L"OFFLINE PREVIEW")!=std::wstring::npos);
    CHECK(IsWindowEnabled(GetDlgItem(offline->handle(),ui::browse_id))&&!IsWindowEnabled(GetDlgItem(offline->handle(),ui::review_id)));
    ++initial.sequence;initial.connected=d::Fact::yes;CHECK(offline->ingest(initial)==p::Update::rejected);
    initial.connected=d::Fact::no;initial.phase=d::Phase::passive;CHECK(offline->ingest(initial)==p::Update::rejected);
    initial.phase=d::Phase::idle;initial.crash=d::CrashSummary{d::CrashState::elf,1,1,1,4,140,0,140};
    CHECK(offline->ingest(initial)==p::Update::rejected);
    // Typed local completion is separate from external model frames and package trust.
    using Profile=ui::CrashProfile;using Crash=d::CrashState;
    const auto offline_hwnd=offline->handle();
    const d::CrashSummary diagnostic{Crash::elf,1,1,1,4,140,0,140};
    CHECK(IsWindowEnabled(GetDlgItem(offline_hwnd,ui::crash_id)));
    name(GetDlgItem(offline_hwnd,ui::crash_id),L"Crash dump");
    const HWND profile_control=GetDlgItem(offline_hwnd,ui::crash_profile_id);
    CHECK(profile_control&&IsWindowEnabled(profile_control));
    CHECK(SendMessageW(profile_control,CB_GETCOUNT,0,0)==4&&SendMessageW(profile_control,CB_GETCURSEL,0,0)==0);
    click(offline_hwnd,ui::crash_id);
    CHECK(text(GetDlgItem(offline_hwnd,ui::status_id)).find(L"choose a diagnostic format")!=std::wstring::npos&&!offline->take_crash());
    CHECK(SendMessageW(profile_control,CB_SETCURSEL,2,0)==2);
    CHECK(!offline->submit_crash(static_cast<Profile>(255),L"C:\\safe\\dump.elf"));
    CHECK(offline->submit_crash(Profile::elf32_riscv,L"C:\\safe\\dump.elf"));
    CHECK(!offline->take_import());
    auto diagnostic_job=offline->take_crash();CHECK(diagnostic_job);
    CHECK(!IsWindowEnabled(GetDlgItem(offline_hwnd,ui::crash_id))&&!IsWindowEnabled(GetDlgItem(offline_hwnd,ui::browse_id))&&!IsWindowEnabled(profile_control));
    CHECK(!offline->finish_import(diagnostic_job->ticket,ui::IntakeOutcome::content_match));
    CHECK(!offline->finish_crash(diagnostic_job->ticket+1,diagnostic));
    CHECK(offline->finish_crash(diagnostic_job->ticket,diagnostic));
    CHECK(text(GetDlgItem(offline_hwnd,ui::status_id)).find(L"Local crash dump: ELF32")!=std::wstring::npos);
    CHECK(!IsWindowEnabled(GetDlgItem(offline_hwnd,ui::review_id)));
    click(offline_hwnd,ui::language_id);
    CHECK(text(GetDlgItem(offline_hwnd,ui::status_id)).find(L"Yerel çökme kaydı: ELF32")!=std::wstring::npos);
    CHECK(SendMessageW(profile_control,CB_GETCOUNT,0,0)==4&&SendMessageW(profile_control,CB_GETCURSEL,0,0)==0);
    CHECK(IsWindowEnabled(profile_control));
    std::cout<<"F044_EXPLICIT_PROFILE_CONTROL_PASS unselected_denial=1 language_reset=1 busy_disabled=1\n";
    // Deterministic UI-to-token cancellation fixture. The joined test worker is
    // gated by latches, not a sleep or a production preview test hook.
    auto source=thermion::core::CancellationSource::create();CHECK(source);
    const auto token=source->token();requests.cancellation=&*source;
    const auto before_cancel=requests.cancels;
    click(offline_hwnd,ui::cancel_id);CHECK(requests.cancels==before_cancel&&!token.cancelled());
    CHECK(offline->submit_crash(Profile::elf32_riscv,L"C:\\safe\\dump.elf"));
    diagnostic_job=offline->take_crash();CHECK(diagnostic_job);
    const auto cancelled_ticket=diagnostic_job->ticket;
    std::latch entered(1),release(1);bool observed_cancel=false;
    std::thread fixture_worker([&]{entered.count_down();release.wait();observed_cancel=token.cancelled();});
    entered.wait();
    CHECK(IsWindowEnabled(GetDlgItem(offline_hwnd,ui::cancel_id))&&!token.cancelled());
    click(offline_hwnd,ui::cancel_id);
    CHECK(requests.cancels==before_cancel+1&&token.cancelled());
    CHECK(offline->handle()&&!IsWindowEnabled(profile_control)&&!IsWindowEnabled(GetDlgItem(offline_hwnd,ui::browse_id)));
    release.count_down();fixture_worker.join();CHECK(observed_cancel);
    requests.cancellation=nullptr;
    CHECK(offline->finish_crash(cancelled_ticket,{Crash::cancelled})&&offline->handle());
    CHECK(text(GetDlgItem(offline_hwnd,ui::status_id)).find(L"İptal edildi")!=std::wstring::npos);
    CHECK(IsWindowEnabled(profile_control)&&!IsWindowEnabled(GetDlgItem(offline_hwnd,ui::cancel_id)));
    click(offline_hwnd,ui::cancel_id);CHECK(requests.cancels==before_cancel+1);
    auto fresh_source=thermion::core::CancellationSource::create();CHECK(fresh_source&&!fresh_source->token().cancelled());
    CHECK(offline->submit_crash(Profile::elf32_riscv,L"C:\\safe\\dump.elf"));
    diagnostic_job=offline->take_crash();CHECK(diagnostic_job&&diagnostic_job->ticket!=cancelled_ticket);
    CHECK(!offline->finish_crash(cancelled_ticket,{Crash::cancelled})&&!fresh_source->token().cancelled());
    CHECK(offline->finish_crash(diagnostic_job->ticket,diagnostic)&&offline->handle());
    CHECK(text(GetDlgItem(offline_hwnd,ui::status_id)).find(L"Yerel çökme kaydı: ELF32")!=std::wstring::npos);
    CHECK(!IsWindowEnabled(GetDlgItem(offline_hwnd,ui::review_id)));
    std::cout<<"F044_CANCEL_TOKEN_FIXTURE_PASS joined_worker=1 idle_denials=2 stale_denial=1 fresh_success=1 no_authority=1\n";
    CHECK(offline->submit_crash(Profile::elf32_riscv,L"C:\\safe\\dump.elf"));
    diagnostic_job=offline->take_crash();CHECK(diagnostic_job);
    const auto cancellations=requests.cancels;
    SendMessageW(offline_hwnd,WM_CLOSE,0,0);SendMessageW(offline_hwnd,WM_CLOSE,0,0);
    CHECK(offline->handle()&&requests.cancels==cancellations+1);
    CHECK(offline->finish_crash(diagnostic_job->ticket,{Crash::cancelled})&&!offline->handle());
    std::cout<<"F044_WINDOW_LANE_PASS languages=2 wrong_completion_denials=2 close_cancel=1 no_authority=1\n";
    offline.reset();SetThreadDpiAwarenessContext(prior);CoUninitialize();
    std::cout<<"P06_01_OFFLINE_UI_PASS positive_device_denials=2\n";
}
