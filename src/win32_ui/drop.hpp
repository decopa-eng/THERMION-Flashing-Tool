#pragma once
#include <thermion/platform/intake.hpp>
#include <thermion/ui/window.hpp>
#include <oleidl.h>
namespace thermion::ui {
inline constexpr UINT intake_message=WM_APP+37;
// Fixed descriptive reason only; no native error data, paths or authority.
enum class CrashSelectionIssue : std::uint8_t {none,dialog,profile,shape,offsets,path,unavailable};
// UI thread only; independent lifetime from HWND for reentrant OLE calls.
class Mailbox final{
    bool allowed_{},dead_{},notification_pending_{};HWND hwnd_{};
    void notify()noexcept;
    std::uint64_t epoch_{1},next_{1},active_{};
    std::optional<ImportJob> queued_;
    std::optional<CrashJob> crash_queued_;
    std::optional<CrashProfile> active_crash_;
    std::optional<p::d::CrashSummary> crash_result_;
    CrashSelectionIssue crash_issue_{CrashSelectionIssue::none};
    IntakeStatus status_{IntakeStatus::idle};IntakeOutcome outcome_{IntakeOutcome::not_reported};
public:
    void attach(HWND h)noexcept{hwnd_=h;}
    void consume_notification()noexcept{notification_pending_=false;}
    void reject(std::uint64_t)noexcept;
    void reject_crash(std::uint64_t,CrashSelectionIssue)noexcept;
    [[nodiscard]] CrashSelectionIssue crash_issue()const noexcept{return crash_issue_;}
    void allow(bool)noexcept;
    void retire()noexcept;
    [[nodiscard]] bool ready()const noexcept{return allowed_&&!dead_&&!queued_&&!crash_queued_&&!active_;}
    [[nodiscard]] std::uint64_t epoch()const noexcept{return epoch_;}
    [[nodiscard]] bool working()const noexcept{return active_!=0;}
    [[nodiscard]] IntakeOutcome outcome()const noexcept{return outcome_;}
    [[nodiscard]] IntakeStatus status()const noexcept{return status_;}
    [[nodiscard]] bool submit(std::uint64_t,std::span<const std::wstring>)noexcept;
    [[nodiscard]] std::optional<ImportJob> take()noexcept;
    [[nodiscard]] bool finish(std::uint64_t,IntakeOutcome=IntakeOutcome::not_reported)noexcept;
    // Prepared diagnostic lane: shares exclusion/tickets, never package outcome.
    [[nodiscard]] bool submit_crash(std::uint64_t,CrashProfile,std::wstring_view)noexcept;
    [[nodiscard]] std::optional<CrashJob> take_crash()noexcept;
    [[nodiscard]] bool finish_crash(std::uint64_t,const p::d::CrashSummary&)noexcept;
    [[nodiscard]] std::optional<p::d::CrashSummary> crash_result()const noexcept{return crash_result_;}
};
class DropTarget final:public IDropTarget{
    ULONG refs_{1};std::shared_ptr<Mailbox> queue_;
    bool candidate_{};std::uint64_t epoch_{};
public:
    explicit DropTarget(std::shared_ptr<Mailbox> q)noexcept:queue_(std::move(q)){}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID,void**)noexcept override;
    ULONG STDMETHODCALLTYPE AddRef()noexcept override{return ++refs_;}
    ULONG STDMETHODCALLTYPE Release()noexcept override{const auto n=--refs_;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE DragEnter(IDataObject*,DWORD,POINTL,DWORD*)noexcept override;
    HRESULT STDMETHODCALLTYPE DragOver(DWORD,POINTL,DWORD*)noexcept override;
    HRESULT STDMETHODCALLTYPE DragLeave()noexcept override{candidate_=false;return S_OK;}
    HRESULT STDMETHODCALLTYPE Drop(IDataObject*,DWORD,POINTL,DWORD*)noexcept override;
};
class DropRegistration final {
    HWND hwnd_{};bool ole_{},registered_{};
public:
    DropRegistration()=default;
    DropRegistration(const DropRegistration&)=delete;DropRegistration& operator=(const DropRegistration&)=delete;
    ~DropRegistration(){close();}
    [[nodiscard]] bool open(HWND,const std::shared_ptr<Mailbox>&)noexcept;
    void revoke()noexcept;
    void close()noexcept;
    [[nodiscard]] bool registered()const noexcept{return registered_;}
};
// Only bounded path selection. No file reads or package parsing here.
[[nodiscard]] bool submit_browse(Mailbox&,std::uint64_t,std::span<const wchar_t>)noexcept;
void browse(HWND,Mailbox&)noexcept;
// Diagnostic admission uses explicit profile IDs 2..4, never extension inference.
// ID 1 remains deliberately unselected; native file filters have no parser authority.
[[nodiscard]] bool submit_crash_browse(Mailbox&,std::uint64_t,DWORD,std::span<const wchar_t>)noexcept;
// Only for a successful native single-selection result, with Win32 offsets.
// The generic strict buffer admission above remains unchanged.
[[nodiscard]] bool submit_native_crash_browse(Mailbox&,std::uint64_t,DWORD,std::span<const wchar_t>,WORD,WORD,bool single_selection)noexcept;
void browse_crash(HWND,Mailbox&,bool turkish,CrashProfile)noexcept;
}
