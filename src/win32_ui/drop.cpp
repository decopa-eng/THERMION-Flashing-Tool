#include "drop.hpp"
#include <ole2.h>
#include <shellapi.h>
#include <shlobj.h>
#include <commdlg.h>
#include <cstring>
#include <algorithm>
namespace thermion::ui {
void Mailbox::notify()noexcept{if(hwnd_&&!notification_pending_)notification_pending_=PostMessageW(hwnd_,intake_message,0,0)!=FALSE;}
void Mailbox::reject(std::uint64_t epoch)noexcept{reject_crash(epoch,CrashSelectionIssue::none);}
void Mailbox::reject_crash(std::uint64_t epoch,CrashSelectionIssue issue)noexcept{
    if(ready()&&epoch==epoch_){
        status_=IntakeStatus::rejected;outcome_=IntakeOutcome::not_reported;crash_result_.reset();
        crash_issue_=issue<=CrashSelectionIssue::unavailable?issue:CrashSelectionIssue::unavailable;notify();
    }
}
void Mailbox::allow(bool yes)noexcept{
    if(dead_||allowed_==yes)return;
    allowed_=yes;++epoch_;
    if(!yes){crash_issue_=CrashSelectionIssue::none;outcome_=IntakeOutcome::not_reported;crash_result_.reset();queued_.reset();crash_queued_.reset();if(active_||status_==IntakeStatus::queued)status_=IntakeStatus::retired;}
    notify();
}
void Mailbox::retire()noexcept{allow(false);dead_=true;queued_.reset();crash_queued_.reset();crash_result_.reset();hwnd_=nullptr;}
bool Mailbox::submit(std::uint64_t epoch,std::span<const std::wstring> paths)noexcept{
    if(!ready()||epoch!=epoch_)return false;
    auto s=intake::select(paths);
    if(!s){reject(epoch);return false;}
    if(next_==std::numeric_limits<std::uint64_t>::max())return false;
    crash_issue_=CrashSelectionIssue::none;crash_result_.reset();queued_.emplace(ImportJob{next_++,std::move(*s)});status_=IntakeStatus::queued;outcome_=IntakeOutcome::not_reported;++epoch_;notify();return true;
}
std::optional<ImportJob> Mailbox::take()noexcept{
    if(dead_||!allowed_||!queued_||active_)return std::nullopt;
    auto job=std::move(queued_);queued_.reset();active_=job->ticket;status_=IntakeStatus::working;notify();return job;
}
bool Mailbox::finish(std::uint64_t ticket,IntakeOutcome outcome)noexcept{
    if(!active_||ticket!=active_||active_crash_)return false;
    if(outcome>IntakeOutcome::unavailable)outcome=IntakeOutcome::unavailable;
    active_=0;++epoch_;
    const bool current=allowed_&&!dead_&&status_==IntakeStatus::working;
    status_=current?IntakeStatus::finished:IntakeStatus::retired;
    outcome_=current?outcome:IntakeOutcome::not_reported;notify();return current;
}
bool Mailbox::submit_crash(std::uint64_t epoch,CrashProfile profile,std::wstring_view path)noexcept{
    if(!ready()||epoch!=epoch_)return false;
    if(profile>CrashProfile::esp_idf_v535_sha256){reject_crash(epoch,CrashSelectionIssue::profile);return false;}
    if(!intake::validate_crash_path(path)){reject_crash(epoch,CrashSelectionIssue::path);return false;}
    if(next_==std::numeric_limits<std::uint64_t>::max())return false;
    try{
        crash_queued_.emplace(CrashJob{next_,profile,std::wstring(path)});
        ++next_;++epoch_;status_=IntakeStatus::queued;outcome_=IntakeOutcome::not_reported;crash_issue_=CrashSelectionIssue::none;crash_result_.reset();notify();return true;
    }catch(const std::bad_alloc&){return false;}
    catch(const std::length_error&){return false;}
}
std::optional<CrashJob> Mailbox::take_crash()noexcept{
    if(dead_||!allowed_||!crash_queued_||active_)return std::nullopt;
    auto job=std::move(crash_queued_);crash_queued_.reset();active_=job->ticket;active_crash_=job->profile;
    status_=IntakeStatus::working;notify();return job;
}
bool Mailbox::finish_crash(std::uint64_t ticket,const p::d::CrashSummary& result)noexcept{
    if(!active_||ticket!=active_||!active_crash_)return false;
    using C=p::d::CrashState;
    const auto profile=*active_crash_;
    const bool profile_matches=result.state<C::elf||
        (profile==CrashProfile::elf32_riscv&&result.state==C::elf)||
        (profile==CrashProfile::esp_idf_v535_crc32&&result.state==C::crc32)||
        (profile==CrashProfile::esp_idf_v535_sha256&&result.state==C::sha256);
    const bool valid=profile_matches&&p::d::crash_valid(result);
    active_=0;active_crash_.reset();++epoch_;
    const bool current=allowed_&&!dead_&&status_==IntakeStatus::working;
    status_=current?IntakeStatus::finished:IntakeStatus::retired;
    outcome_=IntakeOutcome::not_reported;crash_result_.reset();
    if(current)crash_result_=valid?result:p::d::CrashSummary{C::malformed};
    notify();return current&&valid;
}
namespace {
FORMATETC format()noexcept{return {CF_HDROP,nullptr,DVASPECT_CONTENT,-1,TYMED_HGLOBAL};}
bool accepts(IDataObject* data)noexcept{auto f=format();return data&&data->QueryGetData(&f)==S_OK;}
struct Medium{STGMEDIUM m{};bool owned{};~Medium(){if(owned)ReleaseStgMedium(&m);}};
struct Lock{HGLOBAL h;void* p;~Lock(){if(p)GlobalUnlock(h);}};
constexpr std::size_t max_chars=intake::file_cap*(intake::path_cap+1)+1;
bool decode(HGLOBAL h,std::vector<std::wstring>& paths) {
    const auto bytes=GlobalSize(h);if(bytes<sizeof(DROPFILES)+2*sizeof(wchar_t)||bytes>sizeof(DROPFILES)+max_chars*sizeof(wchar_t)+64)return false;
    Lock lock{h,GlobalLock(h)};if(!lock.p)return false;
    DROPFILES header{};std::memcpy(&header,lock.p,sizeof(header));
    if(!header.fWide||header.pFiles<sizeof(header)||header.pFiles%alignof(wchar_t)||header.pFiles>=bytes||(bytes-header.pFiles)%sizeof(wchar_t))return false;
    const auto* chars=reinterpret_cast<const wchar_t*>(static_cast<const std::byte*>(lock.p)+header.pFiles);
    const auto n=(bytes-header.pFiles)/sizeof(wchar_t);
    std::size_t pos=0;
    while(pos<n){
        if(chars[pos]==0)return !paths.empty();
        const auto begin=pos;while(pos<n&&chars[pos]&&pos-begin<=intake::path_cap)++pos;
        if(pos>=n||pos-begin>intake::path_cap||paths.size()>=intake::file_cap)return false;
        paths.emplace_back(chars+begin,pos-begin);++pos;
    }
    return false;
}
}
HRESULT DropTarget::QueryInterface(REFIID id,void** out)noexcept{
    if(!out)return E_POINTER;
    *out=nullptr;if(id!=__uuidof(IUnknown)&&id!=__uuidof(IDropTarget))return E_NOINTERFACE;
    *out=static_cast<IDropTarget*>(this);AddRef();return S_OK;
}
HRESULT DropTarget::DragEnter(IDataObject* data,DWORD,POINTL,DWORD* effect)noexcept{
    if(!effect)return E_POINTER;
    const bool copy=(*effect&DROPEFFECT_COPY)!=0;*effect=DROPEFFECT_NONE;
    epoch_=queue_->epoch();candidate_=copy&&queue_->ready()&&accepts(data)&&queue_->ready()&&epoch_==queue_->epoch();
    if(candidate_)*effect=DROPEFFECT_COPY;
    return S_OK;
}
HRESULT DropTarget::DragOver(DWORD,POINTL,DWORD* effect)noexcept{
    if(!effect)return E_POINTER;
    const bool copy=(*effect&DROPEFFECT_COPY)!=0;
    *effect=copy&&candidate_&&queue_->ready()&&epoch_==queue_->epoch()?DROPEFFECT_COPY:DROPEFFECT_NONE;return S_OK;
}
HRESULT DropTarget::Drop(IDataObject* data,DWORD,POINTL,DWORD* effect)noexcept{
    if(!effect)return E_POINTER;
    const bool copy=(*effect&DROPEFFECT_COPY)!=0;*effect=DROPEFFECT_NONE;
    const bool candidate=std::exchange(candidate_,false);const auto epoch=epoch_;
    if(!copy||!candidate||!queue_->ready()||epoch!=queue_->epoch()||!data)return S_OK;
    try{
        std::vector<std::wstring> paths;
        {auto f=format();Medium medium;
        if(data->GetData(&f,&medium.m)!=S_OK){queue_->reject(epoch);return S_OK;}
        medium.owned=true;
        if(medium.m.tymed!=TYMED_HGLOBAL||!medium.m.hGlobal||!decode(medium.m.hGlobal,paths)){queue_->reject(epoch);return S_OK;}}
        if(queue_->submit(epoch,paths))*effect=DROPEFFECT_COPY;
    }catch(const std::bad_alloc&){return E_OUTOFMEMORY;}
    catch(const std::length_error&){return E_INVALIDARG;}
    return S_OK;
}
bool DropRegistration::open(HWND hwnd,const std::shared_ptr<Mailbox>& q)noexcept{
    if(ole_||!hwnd||!q)return false;
    const auto hr=OleInitialize(nullptr);if(FAILED(hr))return false;
    ole_=true;hwnd_=hwnd;
    auto* target=new(std::nothrow) DropTarget(q);
    if(target){registered_=SUCCEEDED(RegisterDragDrop(hwnd,target));target->Release();}
    // Browse still available if OLE registration itself fails.
    return true;
}
void DropRegistration::revoke()noexcept{
    if(registered_){RevokeDragDrop(hwnd_);registered_=false;}hwnd_=nullptr;
}
void DropRegistration::close()noexcept{
    revoke();if(ole_){OleUninitialize();ole_=false;}
}
void browse(HWND hwnd,Mailbox& q)noexcept{
    if(!q.ready())return;
    const auto epoch=q.epoch();
    try{
        std::vector<wchar_t> buffer(max_chars);
        OPENFILENAMEW f{};f.lStructSize=static_cast<DWORD>(sizeof(f));f.hwndOwner=hwnd;
        f.lpstrFilter=L"Firmware BIN / manifest.txt\0*.bin;manifest.txt\0\0";
        f.lpstrFile=buffer.data();f.nMaxFile=static_cast<DWORD>(buffer.size());
        f.Flags=OFN_EXPLORER|OFN_ALLOWMULTISELECT|OFN_FILEMUSTEXIST|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR|OFN_NODEREFERENCELINKS|OFN_NONETWORKBUTTON|OFN_DONTADDTORECENT;
        if(!GetOpenFileNameW(&f)){if(CommDlgExtendedError())q.reject(epoch);return;}
        if(!q.ready()||epoch!=q.epoch())return;
        if(!submit_browse(q,epoch,buffer))q.reject(epoch);
    }catch(const std::bad_alloc&){}
    catch(const std::length_error&){}
}
bool submit_crash_browse(Mailbox& q,std::uint64_t epoch,DWORD filter,std::span<const wchar_t> buffer)noexcept{
    if(!q.ready()||epoch!=q.epoch()||buffer.empty()||buffer.size()>intake::path_cap+1)return false;
    CrashProfile profile;
    switch(filter){
    case 2:profile=CrashProfile::elf32_riscv;break;
    case 3:profile=CrashProfile::esp_idf_v535_crc32;break;
    case 4:profile=CrashProfile::esp_idf_v535_sha256;break;
    default:return false;
    }
    const auto end=std::find(buffer.begin(),buffer.end(),L'\0');
    if(end==buffer.end()||end==buffer.begin()||
       !std::all_of(end,buffer.end(),[](wchar_t ch){return ch==0;}))return false;
    return q.submit_crash(epoch,profile,std::wstring_view(buffer.data(),static_cast<std::size_t>(end-buffer.begin())));
}
bool submit_native_crash_browse(Mailbox& q,std::uint64_t epoch,DWORD filter,
    std::span<const wchar_t> buffer,WORD file_offset,WORD extension_offset,bool single_selection)noexcept{
    if(!q.ready()||epoch!=q.epoch())return false;
    using I=CrashSelectionIssue;
    const auto deny=[&](I issue){q.reject_crash(epoch,issue);return false;};
    if(filter<2||filter>4)return deny(I::profile);
    if(!single_selection||buffer.empty()||buffer.size()>intake::path_cap+1)return deny(I::shape);
    const auto end=std::find(buffer.begin(),buffer.end(),L'\0');
    if(end==buffer.end()||end==buffer.begin())return deny(I::shape);
    const auto length=static_cast<std::size_t>(end-buffer.begin());
    const std::wstring_view path(buffer.data(),length);
    const auto separator=path.rfind(L'\\'),dot=path.rfind(L'.');
    if(separator==path.npos||dot==path.npos||dot<=separator+1||dot+1>=length||
       file_offset!=separator+1||extension_offset!=dot+1)return deny(I::offsets);
    if(!intake::validate_crash_path(path))return deny(I::path);
    // OPENFILENAMEW without OFN_ALLOWMULTISELECT returns one terminated
    // string. Capacity after its NUL is not part of the returned path.
    // Bind native offsets, then pass only that one string to strict admission.
    if(!submit_crash_browse(q,epoch,filter,buffer.first(length+1)))return deny(I::unavailable);
    return true;
}
void browse_crash(HWND hwnd,Mailbox& q,bool turkish)noexcept{
    if(!q.ready())return;
    const auto epoch=q.epoch();
    std::array<wchar_t,intake::path_cap+1> buffer{};
    // The initial filter intentionally has no usable format. A typed filename
    // under that filter is also rejected. The selected profile is never guessed.
    constexpr wchar_t en[]=L"Choose a dump format\0*.no-format-selected\0ELF32 RISC-V\0*.elf;*.dump;*.bin\0ESP-IDF 5.3.5 CRC32\0*.elf;*.dump;*.bin\0ESP-IDF 5.3.5 SHA-256\0*.elf;*.dump;*.bin\0";
    constexpr wchar_t tr[]=L"Çökme kaydı biçimini seçin\0*.no-format-selected\0ELF32 RISC-V\0*.elf;*.dump;*.bin\0ESP-IDF 5.3.5 CRC32\0*.elf;*.dump;*.bin\0ESP-IDF 5.3.5 SHA-256\0*.elf;*.dump;*.bin\0";
    OPENFILENAMEW f{};f.lStructSize=static_cast<DWORD>(sizeof(f));f.hwndOwner=hwnd;
    f.lpstrTitle=turkish?L"Yerel çökme kaydı — biçimi seçin":L"Local crash dump — choose format";
    f.lpstrFilter=turkish?tr:en;f.nFilterIndex=1;
    f.lpstrFile=buffer.data();f.nMaxFile=static_cast<DWORD>(buffer.size());
    f.Flags=OFN_EXPLORER|OFN_FILEMUSTEXIST|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR|OFN_NODEREFERENCELINKS|OFN_NONETWORKBUTTON|OFN_DONTADDTORECENT;
    if(!GetOpenFileNameW(&f)){if(CommDlgExtendedError())q.reject_crash(epoch,CrashSelectionIssue::dialog);return;}
    if(!q.ready()||epoch!=q.epoch())return;
    (void)submit_native_crash_browse(q,epoch,f.nFilterIndex,buffer,f.nFileOffset,f.nFileExtension,(f.Flags&OFN_ALLOWMULTISELECT)==0);
}
bool submit_browse(Mailbox& q,std::uint64_t epoch,std::span<const wchar_t> buffer)noexcept{
    if(!q.ready()||epoch!=q.epoch()||buffer.empty()||buffer.size()>max_chars)return false;
    try{
        std::vector<std::wstring> paths;
        auto first=std::find(buffer.begin(),buffer.end(),L'\0');
        if(first==buffer.end()||first==buffer.begin()||first+1==buffer.end())return false;
        std::wstring base(buffer.begin(),first);
        if(*(first+1)==0)paths.push_back(std::move(base));
        else{
            auto pos=first+1;
            while(pos!=buffer.end()&&*pos){
                auto end=std::find(pos,buffer.end(),L'\0');if(end==buffer.end()||paths.size()>=intake::file_cap)return false;
                std::wstring leaf(pos,end);
                if(leaf.find_first_of(L"\\/:")!=leaf.npos)return false;
                auto full=base;if(full.empty()||full.back()!=L'\\')full+=L'\\';full+=leaf;paths.push_back(std::move(full));pos=end+1;
            }
            if(pos==buffer.end())return false;
        }
        return q.submit(epoch,paths);
    }catch(const std::bad_alloc&){return false;}
    catch(const std::length_error&){return false;}
}
}
