// Test-only exact private M20 implementation; no production hook.
#include "../../src/composition/main.cpp"
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <ole2.h>
#define CHECK(x) do{if(!(x)){std::cerr<<"M20 fixture failure line "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
namespace fs=std::filesystem;
namespace {
std::array<std::byte,140> synthetic_elf(){
    // Independently assembled structure-only fixture, not a real dump.
    std::array<std::byte,140> x{};
    const auto put=[&](std::size_t at,std::uint32_t v,unsigned n){
        for(unsigned i=0;i<n;++i)x[at+i]=static_cast<std::byte>((v>>(8u*i))&255u);
    };
    put(0,0x464c457f,4);put(4,0x010101,3);
    put(16,4,2);put(18,243,2);put(20,1,4);put(28,52,4);
    put(40,52,2);put(42,32,2);put(44,2,2);
    put(52,1,4);put(56,116,4);put(60,0x3fc80000,4);put(68,4,4);put(72,8,4);put(80,4,4);
    put(84,4,4);put(88,120,4);put(100,20,4);put(112,4,4);
    put(120,4,4);put(124,4,4);put(128,1,4);put(132,0x00545354,4);put(136,0x12345678,4);
    return x;
}
std::wstring shown(const ui::Window& w){
    wchar_t buf[8192]{};
    const int n=GetWindowTextW(GetDlgItem(w.handle(),ui::status_id),buf,static_cast<int>(std::size(buf)));
    CHECK(n>0);return std::wstring(buf,static_cast<std::size_t>(n));
}
void click_cancel(ui::Window& w){
    const HWND h=w.handle(),button=GetDlgItem(h,ui::cancel_id);
    CHECK(h&&button&&IsWindowEnabled(button));
    SendMessageW(h,WM_COMMAND,MAKEWPARAM(ui::cancel_id,BN_CLICKED),reinterpret_cast<LPARAM>(button));
}
void wait_finished(Worker& worker){
    CHECK(worker.active());CHECK(WaitForSingleObject(worker.handle(),10000)==WAIT_OBJECT_0);
    CHECK(worker.active()); // joinable until M20 settles publication
}
void idle(const ui::Window& w){
    CHECK(w.handle());
    CHECK(IsWindowEnabled(GetDlgItem(w.handle(),ui::crash_id)));
    CHECK(IsWindowEnabled(GetDlgItem(w.handle(),ui::crash_profile_id)));
    CHECK(IsWindowEnabled(GetDlgItem(w.handle(),ui::browse_id)));
    CHECK(!IsWindowEnabled(GetDlgItem(w.handle(),ui::cancel_id)));
    CHECK(!IsWindowEnabled(GetDlgItem(w.handle(),ui::review_id)));
}
void cancelled(const ui::Window& w){
    idle(w);const auto status=shown(w);
    CHECK(status.find(L"Local crash dump: Cancelled")!=std::wstring::npos);
    CHECK(status.find(L"Declared B:")==std::wstring::npos);
    CHECK(status.find(L"Load / note segments / notes:")==std::wstring::npos);
}
void positive(const ui::Window& w){
    idle(w);const auto status=shown(w);
    CHECK(status.find(L"Local crash dump: ELF32")!=std::wstring::npos);
    CHECK(status.find(L"structure only; cause not verified")!=std::wstring::npos);
    CHECK(status.find(L"12345678")==std::wstring::npos);
}
std::unique_ptr<ui::Window> create(Worker& worker){
    auto w=ui::Window::create(worker,true,true);CHECK(w&&w->handle());
    d::Frame frame{};frame.operation=1;frame.generation=1;frame.sequence=1;
    CHECK(w->ingest(frame)==p::Update::accepted);idle(*w);return w;
}
// Native package selection: use the same visible filename-control contract
// as the hosted process smoke, with no production test hook. The helper
// thread only drives the modal dialog; Window methods stay on the UI thread.
struct DialogSearch{HWND owner,dialog{},edit{};unsigned edits{};};
BOOL CALLBACK find_dialog(HWND h,LPARAM param){
    auto& q=*reinterpret_cast<DialogSearch*>(param);
    wchar_t cls[128]{};
    if(GetWindow(h,GW_OWNER)==q.owner&&IsWindowVisible(h)&&
       GetClassNameW(h,cls,128)>0&&std::wstring_view(cls)==L"#32770"){
        q.dialog=h;return FALSE;
    }
    return TRUE;
}
BOOL CALLBACK find_edit(HWND h,LPARAM param){
    auto& q=*reinterpret_cast<DialogSearch*>(param);
    wchar_t cls[128]{};
    if(!IsWindowVisible(h)||!IsWindowEnabled(h)||GetClassNameW(h,cls,128)<=0||std::wstring_view(cls)!=L"Edit")return TRUE;
    bool filename=GetDlgCtrlID(h)==0x480;
    for(HWND parent=GetParent(h);!filename&&parent&&parent!=q.dialog;parent=GetParent(parent))
        filename=GetDlgCtrlID(parent)==0x47c;
    if(filename){q.edit=h;++q.edits;}
    return TRUE;
}
void select_package(ui::Window& w,const fs::path& file){
    const HWND owner=w.handle(),browse=GetDlgItem(owner,ui::browse_id);
    const DWORD thread=GetWindowThreadProcessId(owner,nullptr);
    CHECK(owner&&thread&&browse&&IsWindowEnabled(browse));
    const auto path=file.wstring();
    std::thread helper([owner,thread,path]{
        const auto start=GetTickCount64();
        DialogSearch q{owner};
        while(GetTickCount64()-start<15000){
            q.dialog=nullptr;q.edit=nullptr;q.edits=0;
            EnumThreadWindows(thread,find_dialog,reinterpret_cast<LPARAM>(&q));
            if(q.dialog){
                EnumChildWindows(q.dialog,find_edit,reinterpret_cast<LPARAM>(&q));
                if(q.edit&&q.edits==1)break;
            }
            Sleep(25);
        }
        CHECK(q.dialog&&q.edit&&q.edits==1);
        DWORD_PTR result{};
        CHECK(SendMessageTimeoutW(q.edit,WM_SETTEXT,0,reinterpret_cast<LPARAM>(path.c_str()),SMTO_ABORTIFHUNG,3000,&result)&&result);
        const HWND ok=GetDlgItem(q.dialog,IDOK);
        CHECK(ok&&PostMessageW(q.dialog,WM_COMMAND,MAKEWPARAM(IDOK,BN_CLICKED),reinterpret_cast<LPARAM>(ok)));
    });
    SendMessageW(owner,WM_COMMAND,MAKEWPARAM(ui::browse_id,BN_CLICKED),reinterpret_cast<LPARAM>(browse));
    helper.join();
    CHECK(shown(w).find(L"Review request queued")!=std::wstring::npos);
}
std::uint64_t start_package(Worker& worker,ui::Window& w,const fs::path& file){
    CHECK(!worker.active());select_package(w,file);
    auto job=w.take_import();CHECK(job);const auto ticket=job->ticket;
    worker.start(w,std::move(*job));CHECK(worker.active());
    CHECK(shown(w).find(L"Review pending")!=std::wstring::npos);
    CHECK(!IsWindowEnabled(GetDlgItem(w.handle(),ui::review_id)));
    return ticket;
}
std::uint64_t start(Worker& worker,ui::Window& w,const fs::path& file){
    CHECK(!worker.active());CHECK(w.submit_crash(ui::CrashProfile::elf32_riscv,file.wstring()));
    auto job=w.take_crash();CHECK(job);const auto ticket=job->ticket;
    worker.start(w,std::move(*job));CHECK(worker.active());
    CHECK(!IsWindowEnabled(GetDlgItem(w.handle(),ui::crash_id)));
    CHECK(!IsWindowEnabled(GetDlgItem(w.handle(),ui::review_id)));
    CHECK(shown(w).find(L"Review pending")!=std::wstring::npos);
    return ticket;
}
}
int main(){
    CHECK(SUCCEEDED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)));
    wchar_t temp[1024]{},long_temp[1024]{};
    const DWORD n=GetTempPathW(static_cast<DWORD>(std::size(temp)),temp);
    CHECK(n>0&&n<std::size(temp));
    const DWORD m=GetLongPathNameW(temp,long_temp,static_cast<DWORD>(std::size(long_temp)));
    CHECK(m>0&&m<std::size(long_temp));
    const auto dir=fs::path(long_temp)/(L"thermion-worker-"+std::to_wstring(GetCurrentProcessId()));
    CHECK(fs::create_directory(dir));const auto file=dir/L"synthetic.elf";
    const auto original=synthetic_elf();
    {
        std::ofstream out(file,std::ios::binary|std::ios::trunc);CHECK(out);
        out.write(reinterpret_cast<const char*>(original.data()),static_cast<std::streamsize>(original.size()));
        out.close();CHECK(out);
    }
    {
        Worker worker;auto w=create(worker);
        const auto first=start(worker,*w,file);wait_finished(worker);
        CHECK(shown(*w).find(L"Review pending")!=std::wstring::npos);
        worker.complete(*w);CHECK(!worker.active());positive(*w);

        // Deterministic late cancellation after real parsing, before join/publication.
        const auto late=start(worker,*w,file);CHECK(late!=first);wait_finished(worker);
        click_cancel(*w);worker.complete(*w);CHECK(!worker.active());cancelled(*w);

        // Request immediately after start. Scheduling may already have finished
        // native I/O; this is a publication guarantee, not a disk latency claim.
        const auto early=start(worker,*w,file);CHECK(early!=late);
        click_cancel(*w);wait_finished(worker);worker.complete(*w);cancelled(*w);

        const auto fresh=start(worker,*w,file);CHECK(fresh!=early);
        CHECK(!w->finish_crash(early,{d::CrashState::cancelled}));
        wait_finished(worker);worker.complete(*w);positive(*w);
        CHECK(!worker.active());

        // Close while a real completed thread is still joinable.
        (void)start(worker,*w,file);wait_finished(worker);
        const HWND h=w->handle();SendMessageW(h,WM_CLOSE,0,0);SendMessageW(h,WM_CLOSE,0,0);
        CHECK(w->handle()==h&&worker.active());
        worker.complete(*w);CHECK(!w->handle()&&!worker.active());w.reset();

        // Abandon a loop without publishing the worker result.
        w=create(worker);(void)start(worker,*w,file);
        worker.discard();CHECK(!worker.active());
        CHECK(shown(*w).find(L"Review pending")!=std::wstring::npos);
        CHECK(shown(*w).find(L"Local crash dump: ELF32")==std::wstring::npos);
        worker.discard();worker.complete(*w);CHECK(!worker.active());
        CHECK(shown(*w).find(L"Review pending")!=std::wstring::npos);
        w.reset();
    }
    {
        std::array<std::byte,140> actual{};
        std::ifstream in(file,std::ios::binary);CHECK(in);
        in.read(reinterpret_cast<char*>(actual.data()),static_cast<std::streamsize>(actual.size()));
        CHECK(in.gcount()==static_cast<std::streamsize>(actual.size()));
        CHECK(actual==original&&in.peek()==std::char_traits<char>::eof());
    }
    // Real M20 package lane and native dialog: untrusted synthetic bytes
    // can only be reviewed, never admitted. Retire an active generation
    // after requesting close, then ensure only its matching completion settles.
    const auto package=dir/L"synthetic.bin";
    constexpr std::array package_bytes{std::byte{0xe9},std::byte{1},std::byte{2},std::byte{3}};
    {
        std::ofstream out(package,std::ios::binary|std::ios::trunc);CHECK(out);
        out.write(reinterpret_cast<const char*>(package_bytes.data()),static_cast<std::streamsize>(package_bytes.size()));
        out.close();CHECK(out);
    }
    {
        Worker worker;auto w=create(worker);
        ShowWindow(w->handle(),SW_SHOWNOACTIVATE);
        const auto first=start_package(worker,*w,package);wait_finished(worker);
        worker.complete(*w);CHECK(!worker.active());idle(*w);
        CHECK(shown(*w).find(L"Package catalog mismatch")!=std::wstring::npos);
        const auto retired=start_package(worker,*w,package);CHECK(retired!=first);wait_finished(worker);
        const HWND h=w->handle();SendMessageW(h,WM_CLOSE,0,0);SendMessageW(h,WM_CLOSE,0,0);
        CHECK(w->handle()==h&&worker.active());
        d::Frame fresh{};fresh.operation=2;fresh.generation=2;fresh.sequence=1;
        CHECK(w->ingest(fresh)==p::Update::accepted);
        CHECK(shown(*w).find(L"Request retired")!=std::wstring::npos);
        CHECK(!w->finish_import(first,ui::IntakeOutcome::content_match));
        CHECK(w->handle()==h&&worker.active());
        CHECK(!IsWindowEnabled(GetDlgItem(h,ui::review_id)));
        worker.complete(*w);CHECK(!worker.active()&&!w->handle());
        w.reset();
        w=create(worker);ShowWindow(w->handle(),SW_SHOWNOACTIVATE);
        (void)start_package(worker,*w,package);wait_finished(worker);
        SendMessageW(w->handle(),WM_CLOSE,0,0);
        CHECK(w->handle()&&worker.active());
        worker.complete(*w);CHECK(!worker.active()&&!w->handle());
    }
    {
        std::array<std::byte,4> actual{};
        std::ifstream in(package,std::ios::binary);CHECK(in);
        in.read(reinterpret_cast<char*>(actual.data()),static_cast<std::streamsize>(actual.size()));
        CHECK(in.gcount()==static_cast<std::streamsize>(actual.size())&&actual==package_bytes&&in.peek()==std::char_traits<char>::eof());
    }
    CHECK(fs::remove(package)&&fs::remove(file)&&fs::remove(dir));CoUninitialize();
    std::cout<<"M20_PACKAGE_WORKER_PASS native_dialog=3 catalog_denial=1 stale_denial=1 retired_close=1 current_close=1 immutable=1 no_authority=1\n";
    std::cout<<"M20_ACTUAL_WORKER_PASS positive=2 late_cancel=1 early_cancel=1 stale_denial=1 close_join=1 discard=1 idempotent=1 immutable=1 no_device_authority=1\n";
}
