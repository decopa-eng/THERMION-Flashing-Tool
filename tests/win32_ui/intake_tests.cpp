#include "drop.hpp"
#include <thermion/package/intake.hpp>
#include <ole2.h>
#include <shellapi.h>
#include <shlobj.h>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <iostream>
#include <cstring>
namespace ui=thermion::ui;
namespace p=thermion::platform::intake;
namespace c=thermion::core;
namespace k=thermion::package;
namespace fs=std::filesystem;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
// A custom STGMEDIUM release owner exercises the actual ReleaseStgMedium
// callback boundary. It owns the HGLOBAL; the target must release it once.
struct ReleaseOwner final:IUnknown{
    ULONG refs{1};HGLOBAL memory;std::shared_ptr<ui::Mailbox> queue;unsigned& releases;
    ReleaseOwner(HGLOBAL h,std::shared_ptr<ui::Mailbox> q,unsigned& count)noexcept
        :memory(h),queue(std::move(q)),releases(count){}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id,void** out)noexcept override{
        if(!out)return E_POINTER;
        *out=nullptr;if(id!=__uuidof(IUnknown))return E_NOINTERFACE;
        *out=static_cast<IUnknown*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()noexcept override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release()noexcept override{
        const auto n=--refs;
        if(!n){++releases;CHECK(GlobalFree(memory)==nullptr);
            if(queue){queue->allow(false);queue->allow(true);}
            delete this;}
        return n;
    }
};
struct Data final:IDataObject{
    ULONG refs=1;std::vector<wchar_t> payload;std::shared_ptr<ui::Mailbox> retire_on_get,retire_on_query,retire_on_release;unsigned gets{},releases{};
    bool wide=true,wrong_format=false,bad_offset=false,custom_release=false;
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id,void** out)noexcept override{
        if(!out)return E_POINTER;*out=nullptr;
        if(id!=__uuidof(IUnknown)&&id!=__uuidof(IDataObject))return E_NOINTERFACE;
        *out=static_cast<IDataObject*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()noexcept override{return ++refs;}
    ULONG STDMETHODCALLTYPE Release()noexcept override{return --refs;}
    HRESULT STDMETHODCALLTYPE GetData(FORMATETC* f,STGMEDIUM* m)noexcept override{
        ++gets;if(!m||QueryGetData(f)!=S_OK)return DV_E_FORMATETC;
        HGLOBAL h=GlobalAlloc(GMEM_MOVEABLE|GMEM_ZEROINIT,sizeof(DROPFILES)+payload.size()*sizeof(wchar_t));if(!h)return E_OUTOFMEMORY;
        auto* mem=GlobalLock(h);if(!mem){GlobalFree(h);return E_OUTOFMEMORY;}
        DROPFILES header{};header.pFiles=bad_offset?0xffffffffu:static_cast<DWORD>(sizeof(header));header.fWide=wide?TRUE:FALSE;
        std::memcpy(mem,&header,sizeof(header));std::memcpy(static_cast<std::byte*>(mem)+sizeof(header),payload.data(),payload.size()*sizeof(wchar_t));
        GlobalUnlock(h);*m={};m->tymed=TYMED_HGLOBAL;m->hGlobal=h;
        if(custom_release){
            auto* owner=new(std::nothrow) ReleaseOwner(h,retire_on_release,releases);
            if(!owner){GlobalFree(h);*m={};return E_OUTOFMEMORY;}
            m->pUnkForRelease=owner;
        }
        if(retire_on_get){retire_on_get->allow(false);retire_on_get->allow(true);}
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDataHere(FORMATETC*,STGMEDIUM*)noexcept override{return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE QueryGetData(FORMATETC* f)noexcept override{
        if(retire_on_query){retire_on_query->allow(false);retire_on_query->allow(true);}
        return f&&!wrong_format&&f->cfFormat==CF_HDROP&&f->tymed==TYMED_HGLOBAL?S_OK:DV_E_FORMATETC;
    }
    HRESULT STDMETHODCALLTYPE GetCanonicalFormatEtc(FORMATETC*,FORMATETC*)noexcept override{return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE SetData(FORMATETC*,STGMEDIUM*,BOOL)noexcept override{return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE EnumFormatEtc(DWORD,IEnumFORMATETC**)noexcept override{return E_NOTIMPL;}
    HRESULT STDMETHODCALLTYPE DAdvise(FORMATETC*,DWORD,IAdviseSink*,DWORD*)noexcept override{return OLE_E_ADVISENOTSUPPORTED;}
    HRESULT STDMETHODCALLTYPE DUnadvise(DWORD)noexcept override{return OLE_E_ADVISENOTSUPPORTED;}
    HRESULT STDMETHODCALLTYPE EnumDAdvise(IEnumSTATDATA**)noexcept override{return OLE_E_ADVISENOTSUPPORTED;}
    void paths(std::initializer_list<std::wstring_view> list){payload.clear();for(auto s:list){payload.insert(payload.end(),s.begin(),s.end());payload.push_back(0);}payload.push_back(0);}
};
DWORD drop(ui::DropTarget& target,Data& d,DWORD effects){
    DWORD e=effects;CHECK(SUCCEEDED(target.DragEnter(&d,0,{},&e)));
    e=effects;CHECK(SUCCEEDED(target.DragOver(0,{},&e)));
    e=effects;CHECK(SUCCEEDED(target.Drop(&d,0,{},&e)));return e;
}
void write(const fs::path& file,std::span<const std::byte> bytes){
    std::ofstream out(file,std::ios::binary|std::ios::trunc);CHECK(out);
    out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));out.close();CHECK(out);
}
p::Result<p::Capture> capture(const fs::path& file,const c::CancellationToken& t){
    const std::array names{file.wstring()};auto s=p::select(names);CHECK(s);return p::capture(*s,t);
}
int main(){
    CHECK(SUCCEEDED(OleInitialize(nullptr)));
    struct OleScope{~OleScope(){OleUninitialize();}} ole;
    auto cancel=c::CancellationSource::create();CHECK(cancel);const auto token=cancel->token();
    const std::array invalid{L"C:relative.bin",L"\\\\server\\share\\a.bin",L"\\\\?\\C:\\a.bin",L"C:\\a.bin:secret",L"C:\\a\\..\\b.bin",L"C:\\a.\\b.bin",L"C:\\a \\b.bin",L"C:\\CON.bin",L"C:\\LPT\u00b9.bin",L"C:/a.bin",L"C:\\x\\\\a.bin",L"C:\\A~1.bin",L"C:\\a.zip",L"C:\\run.exe",L"C:\\other.txt"};
    for(auto path:invalid){std::array names{std::wstring(path)};CHECK(!p::select(names));}
    const std::array dup{std::wstring(L"C:\\one\\a.bin"),std::wstring(L"D:\\two\\A.BIN")};CHECK(!p::select(dup));
    std::wstring deep=L"C:\\";for(unsigned n=0;n<16;++n)deep+=L"a\\";deep+=L"x.bin";CHECK(!p::select(std::array{deep}));
    std::vector<std::wstring> too_many(65,L"C:\\x.bin");CHECK(!p::select(too_many));
    auto mailbox=std::make_shared<ui::Mailbox>();
    auto* target=new ui::DropTarget(mailbox);Data d;d.paths({L"C:\\safe\\one.bin",L"C:\\safe\\manifest.txt"});
    CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE&&d.gets==0);
    mailbox->allow(true);CHECK(drop(*target,d,DROPEFFECT_MOVE)==DROPEFFECT_NONE&&d.gets==0);
    CHECK(drop(*target,d,DROPEFFECT_COPY|DROPEFFECT_MOVE)==DROPEFFECT_COPY&&d.gets==1);
    CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE&&d.gets==1);
    auto job=mailbox->take();CHECK(job&&job->selection.paths().size()==2&&!mailbox->ready());
    CHECK(!mailbox->finish(job->ticket+1));mailbox->allow(false);mailbox->allow(true);
    CHECK(!mailbox->finish(job->ticket,ui::IntakeOutcome::content_match)&&mailbox->ready());
    CHECK(mailbox->outcome()==ui::IntakeOutcome::not_reported);
    unsigned malformed=0;
    d.wide=false;CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);d.wide=true;++malformed;
    d.bad_offset=true;CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);d.bad_offset=false;++malformed;
    d.wrong_format=true;CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);d.wrong_format=false;++malformed;
    d.paths({L"\\\\host\\share\\one.bin"});CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);++malformed;
    d.paths({L"C:\\safe\\a.zip"});CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);++malformed;
    d.paths({L"C:\\safe\\one.bin"});d.retire_on_get=mailbox;CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);d.retire_on_get.reset();++malformed;
    // QueryGetData may reenter before DragEnter returns; do not acquire
    // a medium or queue a path if the candidate epoch was retired.
    {const auto gets_before=d.gets;d.retire_on_query=mailbox;
     CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE);
     CHECK(d.gets==gets_before&&mailbox->ready()&&!mailbox->take());
     d.retire_on_query.reset();++malformed;}
    // ReleaseStgMedium may also reenter after the data has been decoded.
    // Test a successful ownership release, then a stale release and a
    // malformed medium, each with exactly one actual release callback.
    d.custom_release=true;const auto released=d.releases;
    CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_COPY&&d.releases==released+1);
    job=mailbox->take();CHECK(job&&mailbox->finish(job->ticket,ui::IntakeOutcome::catalog_rejected));
    d.retire_on_release=mailbox;
    CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE&&d.releases==released+2);
    CHECK(mailbox->ready()&&!mailbox->take());d.retire_on_release.reset();++malformed;
    d.bad_offset=true;
    CHECK(drop(*target,d,DROPEFFECT_COPY)==DROPEFFECT_NONE&&d.releases==released+3);
    CHECK(mailbox->ready()&&!mailbox->take());d.bad_offset=false;d.custom_release=false;++malformed;
    std::cout<<"M19_OLE_REENTRANCY_PASS query_denial=1 release_denial=1 owned_positive=1 malformed_release=1 release_callbacks=3 no_authority=1\n";
    DWORD effect=DROPEFFECT_COPY;CHECK(SUCCEEDED(target->DragEnter(&d,0,{},&effect))&&effect==DROPEFFECT_COPY);
    CHECK(SUCCEEDED(target->DragLeave()));effect=DROPEFFECT_COPY;CHECK(SUCCEEDED(target->Drop(&d,0,{},&effect))&&effect==DROPEFFECT_NONE);++malformed;
    constexpr wchar_t browse[]=L"C:\\safe\0one.bin\0manifest.txt\0";
    CHECK(ui::submit_browse(*mailbox,mailbox->epoch(),browse));job=mailbox->take();CHECK(job&&job->selection.paths()[0]==L"C:\\safe\\one.bin");
    CHECK(mailbox->finish(job->ticket,ui::IntakeOutcome::catalog_rejected));CHECK(mailbox->outcome()==ui::IntakeOutcome::catalog_rejected);constexpr wchar_t bad[]=L"C:\\safe\0..\\x.bin\0";
    CHECK(!ui::submit_browse(*mailbox,mailbox->epoch(),bad));
    constexpr wchar_t one[]=L"C:\\safe\\one.bin\0";CHECK(ui::submit_browse(*mailbox,mailbox->epoch(),one));mailbox->retire();CHECK(!mailbox->take()&&!mailbox->ready()&&mailbox->outcome()==ui::IntakeOutcome::not_reported);CHECK(target->Release()==0);
    // Explicit diagnostic jobs share exclusion/ticket retirement, not package authority.
    {ui::Mailbox q;q.allow(true);using P=ui::CrashProfile;using C=ui::p::d::CrashState;
     const std::wstring path=L"C:\\safe\\sample.elf";
     const std::array package{std::wstring(L"C:\\safe\\one.bin")};
     const ui::p::d::CrashSummary elf{C::elf,1,1,1,4,140,0,140};
     unsigned positive=0,denials=0;
     auto epoch=q.epoch();
     CHECK(!q.submit_crash(epoch,static_cast<P>(255),path));++denials;
     CHECK(!q.submit_crash(epoch,P::elf32_riscv,L"C:relative.elf"));++denials;
     CHECK(q.submit_crash(epoch,P::elf32_riscv,path));++positive;
     CHECK(!q.submit(epoch,package)&&!q.take());++denials;
     auto crash_job=q.take_crash();CHECK(crash_job&&crash_job->path==path&&crash_job->profile==P::elf32_riscv&&q.working());++positive;
     CHECK(!q.finish(crash_job->ticket,ui::IntakeOutcome::content_match)&&q.working());++denials;
     CHECK(!q.finish_crash(crash_job->ticket+1,elf)&&q.working());++denials;
     CHECK(q.finish_crash(crash_job->ticket,elf)&&q.crash_result()==elf&&q.outcome()==ui::IntakeOutcome::not_reported);++positive;
     CHECK(!q.finish_crash(crash_job->ticket,elf));++denials;
     CHECK(!q.submit_crash(epoch,P::elf32_riscv,path));++denials;
     CHECK(q.submit_crash(q.epoch(),P::esp_idf_v535_crc32,path));crash_job=q.take_crash();CHECK(crash_job);
     CHECK(!q.finish_crash(crash_job->ticket,elf)&&!q.working()&&q.crash_result()->state==C::malformed);++denials;
     CHECK(q.submit_crash(q.epoch(),P::elf32_riscv,path));crash_job=q.take_crash();CHECK(crash_job);
     q.allow(false);q.allow(true);
     CHECK(!q.finish_crash(crash_job->ticket,elf)&&!q.crash_result()&&q.ready());++denials;
     CHECK(q.submit(q.epoch(),package));auto pkg_job=q.take();CHECK(pkg_job);
     CHECK(!q.finish_crash(pkg_job->ticket,elf)&&q.working());++denials;
     CHECK(q.finish(pkg_job->ticket,ui::IntakeOutcome::catalog_rejected)&&!q.crash_result());++positive;
     CHECK(q.submit_crash(q.epoch(),P::esp_idf_v535_sha256,path));crash_job=q.take_crash();CHECK(crash_job);
     CHECK(q.finish_crash(crash_job->ticket,ui::p::d::CrashSummary{C::cancelled})&&q.crash_result()->state==C::cancelled);++positive;
     CHECK(q.submit_crash(q.epoch(),P::elf32_riscv,path));q.retire();
     CHECK(!q.take_crash()&&!q.crash_result()&&!q.ready());++denials;
     CHECK(positive==5&&denials==11);
     std::cout<<"F044_REQUEST_LANE_PASS positive="<<positive<<" denials="<<denials<<" package_separate=1 stale_denied=1\n";}
    // Dialog output admission: explicit filter, single terminated path, epoch.
    {ui::Mailbox dialog_queue;dialog_queue.allow(true);using Profile=ui::CrashProfile;using Crash=ui::p::d::CrashState;
     constexpr wchar_t selected[]=L"C:\\safe\\sample.bin";
     constexpr wchar_t multiple[]=L"C:\\safe\\sample.bin\0other.bin\0";
     constexpr wchar_t missing[]{L'C',L':',L'\\',L'x'};
     constexpr wchar_t remote[]=L"\\\\host\\share\\sample.bin";
     constexpr wchar_t manifest_path[]=L"C:\\safe\\manifest.txt";
     unsigned accepts=0,rejects=0;
     const auto initial_epoch=dialog_queue.epoch();
     for(const DWORD filter:{0ul,1ul,5ul,0xfffffffful}){
         CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,filter,selected));++rejects;
     }
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,multiple));++rejects;
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,missing));++rejects;
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,{}));++rejects;
     std::array<wchar_t,p::path_cap+2> oversized{};
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,oversized));++rejects;
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,remote));++rejects;
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,manifest_path));++rejects;
     for(const DWORD filter:{2ul,3ul,4ul}){
         const auto epoch=dialog_queue.epoch();
         CHECK(ui::submit_crash_browse(dialog_queue,epoch,filter,selected));
         auto diagnostic_job=dialog_queue.take_crash();
         CHECK(diagnostic_job&&diagnostic_job->path==selected&&diagnostic_job->profile==static_cast<Profile>(filter-2));
         CHECK(dialog_queue.finish_crash(diagnostic_job->ticket,ui::p::d::CrashSummary{Crash::cancelled}));
         ++accepts;
     }
     CHECK(!ui::submit_crash_browse(dialog_queue,initial_epoch,2,selected));++rejects;
     const std::array pkg_paths{std::wstring(L"C:\\safe\\one.bin")};
     CHECK(dialog_queue.submit(dialog_queue.epoch(),pkg_paths));
     CHECK(!ui::submit_crash_browse(dialog_queue,dialog_queue.epoch(),2,selected));++rejects;
     auto pending_package=dialog_queue.take();CHECK(pending_package);
     CHECK(dialog_queue.finish(pending_package->ticket,ui::IntakeOutcome::catalog_rejected));
     dialog_queue.retire();
     CHECK(!ui::submit_crash_browse(dialog_queue,dialog_queue.epoch(),2,selected));++rejects;
     CHECK(accepts==3&&rejects==13);
     std::cout<<"F044_DIALOG_ADMISSION_PASS positive="<<accepts<<" denials="<<rejects<<" explicit_profile=1 single_path=1\n";}
    // Successful native single-selection contract: tail capacity is not a
    // second selection; filename and extension offsets must corroborate it.
    {ui::Mailbox native_queue;native_queue.allow(true);
     using Crash=ui::p::d::CrashState;
     constexpr wchar_t full[]=L"C:\\safe\\sample.bin";
     constexpr wchar_t tail[]=L"C:\\safe\\sample.bin\0unused-tail";
     constexpr wchar_t directory_list[]=L"C:\\safe\0sample.bin\0";
     constexpr wchar_t no_end[]{L'C',L':',L'\\',L'x'};
     constexpr wchar_t remote_native[]=L"\\\\host\\share\\sample.bin";
     unsigned positive=0,denials=0;
     const auto epoch=native_queue.epoch();
     CHECK(!ui::submit_crash_browse(native_queue,epoch,2,tail));++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,tail,8,15,false)&&native_queue.crash_issue()==ui::CrashSelectionIssue::shape);++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,1,full,8,15,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::profile);++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,full,7,15,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::offsets);++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,full,8,14,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::offsets);++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,directory_list,8,15,true));++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,no_end,3,4,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::shape);++denials;
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,remote_native,13,20,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::path);++denials;
     for(const auto buffer:{std::span<const wchar_t>(full),std::span<const wchar_t>(tail)}){
         CHECK(ui::submit_native_crash_browse(native_queue,native_queue.epoch(),2,buffer,8,15,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::none);
         auto native_job=native_queue.take_crash();CHECK(native_job&&native_job->path==full);
         CHECK(native_queue.finish_crash(native_job->ticket,ui::p::d::CrashSummary{Crash::cancelled}));++positive;
     }
     CHECK(!ui::submit_native_crash_browse(native_queue,epoch,2,full,8,15,true)&&native_queue.crash_issue()==ui::CrashSelectionIssue::none);++denials;
     CHECK(positive==2&&denials==9);
     std::cout<<"F044_NATIVE_SINGLE_SELECTION_PASS positive="<<positive<<" denials="<<denials<<" strict_generic=1\n";}
    wchar_t temp[1024]{};const auto len=GetTempPathW(static_cast<DWORD>(std::size(temp)),temp);CHECK(len>0&&len<std::size(temp));
    wchar_t long_temp[1024]{};const auto long_len=GetLongPathNameW(temp,long_temp,static_cast<DWORD>(std::size(long_temp)));CHECK(long_len>0&&long_len<std::size(long_temp));
    const auto dir=fs::path(long_temp)/(L"thermion-intake-"+std::to_wstring(GetCurrentProcessId()));CHECK(fs::create_directory(dir));
    struct Cleanup{fs::path p;~Cleanup(){std::error_code ec;fs::remove_all(p,ec);}} cleanup{dir};
    const std::array good{std::byte{0xe9},std::byte{1},std::byte{2},std::byte{3}};
    const auto path=dir/L"one.bin";write(path,good);auto captured=capture(path,token);
    if(!captured)std::cerr<<"capture_error="<<static_cast<unsigned>(captured.error())<<"\n";
    CHECK(captured&&captured->files().size()==1&&captured->files()[0].bytes().size()==good.size());
    const std::array other{std::byte{0xe9},std::byte{9},std::byte{8},std::byte{7}};write(path,other);
    CHECK(std::equal(captured->files()[0].bytes().begin(),captured->files()[0].bytes().end(),good.begin()));
    HANDLE writer=CreateFileW(path.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);CHECK(writer!=INVALID_HANDLE_VALUE);
    CHECK(!capture(path,token));CloseHandle(writer);
    const auto hard=dir/L"hard.bin";CHECK(CreateHardLinkW(hard.c_str(),path.c_str(),nullptr));CHECK(!capture(hard,token));CHECK(DeleteFileW(hard.c_str()));
    const auto link=dir/L"linked.bin";CHECK(CreateSymbolicLinkW(link.c_str(),path.c_str(),SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)||CreateSymbolicLinkW(link.c_str(),path.c_str(),0));CHECK(!capture(link,token));CHECK(DeleteFileW(link.c_str()));
    const auto sub=dir/L"real";CHECK(fs::create_directory(sub));write(sub/L"two.bin",good);
    const auto alias=dir/L"alias";CHECK(CreateSymbolicLinkW(alias.c_str(),sub.c_str(),SYMBOLIC_LINK_FLAG_DIRECTORY|SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)||CreateSymbolicLinkW(alias.c_str(),sub.c_str(),SYMBOLIC_LINK_FLAG_DIRECTORY));
    CHECK(!capture(alias/L"two.bin",token));CHECK(RemoveDirectoryW(alias.c_str()));
    const auto big=dir/L"big.bin";write(big,good);fs::resize_file(big,p::image_cap+1);auto oversize=capture(big,token);CHECK(!oversize&&oversize.error()==p::Error::size);
    // A caller may tighten, never widen, the generic capture ceilings.
    const auto sized=dir/L"bounded.bin";write(sized,good);fs::resize_file(sized,4096);
    auto bounded=p::select(std::array{sized.wstring()});CHECK(bounded);
    CHECK(p::capture(*bounded,token));
    CHECK(p::capture(*bounded,token,{4096,4096}));
    for(const auto limits:{p::CaptureLimits{4095,4096},p::CaptureLimits{4096,4095},p::CaptureLimits{0,4096},p::CaptureLimits{4096,0},p::CaptureLimits{p::image_cap+1,p::total_cap},p::CaptureLimits{p::image_cap,p::total_cap+1}}){
        const auto denial=p::capture(*bounded,token,limits);CHECK(!denial&&denial.error()==p::Error::size);
    }
    auto pair=p::select(std::array{path.wstring(),sized.wstring()});CHECK(pair);
    auto aggregate=p::capture(*pair,token,{4096,4099});CHECK(!aggregate&&aggregate.error()==p::Error::size);
    CHECK(p::capture(*pair,token,{4096,4100}));
    const auto disguised=dir/L"archive.bin";const std::array zip{std::byte{0x50},std::byte{0x4b},std::byte{3},std::byte{4}};write(disguised,zip);
    const auto rejected=capture(disguised,token);CHECK(!rejected&&rejected.error()==p::Error::unsupported);
    const auto fake_dir=dir/L"folder.bin";CHECK(fs::create_directory(fake_dir));CHECK(!capture(fake_dir,token));
    std::vector<std::wstring> all;std::string manifest="THERMION-PACKAGE-V1\npanda-breath-c3-factory-v1\n";
    constexpr std::array<std::string_view,5> roles{"bootloader","partition","nvs","ota_metadata","application"};
    std::size_t n=0;
    for(const auto& item:k::factory_catalog()){
        const std::wstring filename(item.name.begin(),item.name.end());const auto file=dir/filename;
        write(file,std::vector<std::byte>(item.length,std::byte{0x33}));all.push_back(file.wstring());
        manifest+=roles[n++];manifest+='|';manifest+=item.name;manifest+='|';manifest+=std::to_string(item.offset);manifest+='|';manifest+=std::to_string(item.length);manifest+='|';manifest+=item.sha256;manifest+='\n';
    }
    const auto mf=dir/L"manifest.txt";write(mf,std::as_bytes(std::span(manifest.data(),manifest.size())));all.push_back(mf.wstring());
    auto selection=p::select(all);CHECK(selection);auto files=p::capture(*selection,token);CHECK(files&&files->files().size()==6);
    std::size_t largest=0;for(const auto& item:k::factory_catalog())if(item.length>largest)largest=item.length;
    auto tight=p::capture(*selection,token,{largest,k::payload_bytes+k::manifest_cap});CHECK(tight&&tight->files().size()==6);
    auto forged=k::stage_capture(*tight,token);CHECK(!forged&&forged.error()==k::Error::digest);
    // Diagnostic intake is a separate byte-only capability, not a package.
    const std::array elf{std::byte{0x7f},std::byte{0x45},std::byte{0x4c},std::byte{0x46}};
    const auto dump=dir/L"sample.elf";write(dump,elf);
    const auto raw=dir/L"sample.bin";write(raw,elf);
    unsigned crash_positive=0,crash_denials=0;
    for(const auto& input:{dump,raw}){
        const auto read=p::capture_crash_file(input.wstring(),token);
        CHECK(read&&std::equal(read->begin(),read->end(),elf.begin(),elf.end()));++crash_positive;
    }
    CHECK(!p::select(std::array{dump.wstring()}));++crash_denials;
    const auto raw_package=capture(raw,token);CHECK(!raw_package&&raw_package.error()==p::Error::unsupported);++crash_denials;
    const auto deny=[&](std::wstring_view input,p::Error expected,const c::CancellationToken& ct){
        const auto result=p::capture_crash_file(input,ct);CHECK(!result&&result.error()==expected);++crash_denials;
    };
    deny(L"C:relative.elf",p::Error::path,token);
    deny(mf.wstring(),p::Error::unsupported,token);
    deny(disguised.wstring(),p::Error::unsupported,token);
    const auto large=dir/L"large.dump";write(large,good);fs::resize_file(large,p::crash_file_cap+1);
    deny(large.wstring(),p::Error::size,token);
    fs::resize_file(large,p::crash_file_cap);CHECK(p::capture_crash_file(large.wstring(),token));++crash_positive;
    const auto empty=dir/L"empty.dump";write(empty,{});const auto zero=p::capture_crash_file(empty.wstring(),token);
    CHECK(zero&&zero->empty());++crash_positive;
    const auto dump_hard=dir/L"hard.elf";CHECK(CreateHardLinkW(dump_hard.c_str(),dump.c_str(),nullptr));
    deny(dump_hard.wstring(),p::Error::unsafe,token);CHECK(DeleteFileW(dump_hard.c_str()));
    const auto dump_link=dir/L"linked.elf";CHECK(CreateSymbolicLinkW(dump_link.c_str(),dump.c_str(),SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)||CreateSymbolicLinkW(dump_link.c_str(),dump.c_str(),0));
    deny(dump_link.wstring(),p::Error::unsafe,token);CHECK(DeleteFileW(dump_link.c_str()));
    HANDLE dump_writer=CreateFileW(dump.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);CHECK(dump_writer!=INVALID_HANDLE_VALUE);
    deny(dump.wstring(),p::Error::unsafe,token);CloseHandle(dump_writer);
    CHECK(cancel->request_cancel());CHECK(!p::capture(*selection,token)&&!k::stage_capture(*files,token));
    deny(dump.wstring(),p::Error::cancelled,token);
    CHECK(crash_positive==4&&crash_denials==10);
    std::cout<<"F044_LOCAL_CAPTURE_PASS positive="<<crash_positive<<" denials="<<crash_denials<<" package_separate=1 no_device=1\n";
    std::cout<<"P05_05_INTAKE_PASS lexical_denials="<<invalid.size()+3<<" ole_denials="<<malformed<<" browse_paths=2 immutable=1 writer_denied=1 hardlink_denied=1 reparse_denials=2 oversize_denied=1 tighter_budget_denials=7 tighter_budget_accepts=3 archive_denied=1 forged_catalog_denied=1 native_device_calls=0\n";
}
