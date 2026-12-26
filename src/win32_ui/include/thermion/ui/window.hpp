#pragma once
#include <thermion/presentation/view.hpp>
#include <thermion/platform/intake.hpp>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <memory>
namespace thermion::ui {
namespace p=presentation;
namespace intake=platform::intake;
enum class IntakeStatus : std::uint8_t {idle,queued,working,rejected,retired,finished};
enum class IntakeOutcome : std::uint8_t {not_reported,capture_rejected,catalog_rejected,content_match,cancelled,unavailable};
struct ImportJob {std::uint64_t ticket;intake::Selection selection;};
// Explicit profile, never inferred from extension. No package Selection.
enum class CrashProfile : std::uint8_t {elf32_riscv,esp_idf_v535_crc32,esp_idf_v535_sha256};
struct CrashJob {std::uint64_t ticket;CrashProfile profile;std::wstring path;};
enum class Request : std::uint8_t {review,cancel};
class Requests{
public:
    virtual ~Requests()=default;
    virtual void request(Request)noexcept=0;
};
struct RenderStats {
    unsigned paints{},hardware_attempts{},software_attempts{},d2d_frames{},hardware_frames{},software_frames{},gdi_frames{},discards{},losses{},brand_frames{};
};
inline constexpr int mode_id=101,language_id=102,review_id=103,cancel_id=104,status_id=105,browse_id=107,crash_id=108,crash_profile_id=109;
class Window final {
    struct State;
    std::unique_ptr<State> state_;
    explicit Window(std::unique_ptr<State>)noexcept;
public:
    Window(const Window&)=delete;Window& operator=(const Window&)=delete;
    ~Window();
    // UI-thread-affine, including destruction; non-reentrant sink outlives window.
    // Caller must settle any live operation before destruction. No worker or device provider here.
    [[nodiscard]] static std::unique_ptr<Window> create(Requests&,bool software_only=false,bool offline_only=false)noexcept;
    [[nodiscard]] HWND handle()const noexcept;
    [[nodiscard]] UINT dpi()const noexcept;
    [[nodiscard]] RenderStats stats()const noexcept;
    [[nodiscard]] bool reduced_motion()const noexcept;
    [[nodiscard]] p::Update ingest(const p::d::Frame&)noexcept;
    [[nodiscard]] bool drop_registered()const noexcept;
    // UI takes a bounded path request; M20 worker performs M02 capture and
    // M06 validation. Completion reports only current ticket, never trust.
    [[nodiscard]] std::optional<ImportJob> take_import()noexcept;
    [[nodiscard]] bool finish_import(std::uint64_t,IntakeOutcome=IntakeOutcome::not_reported)noexcept;
    // Only offline preview; explicit local path/profile, same mailbox admission.
    [[nodiscard]] bool submit_crash(CrashProfile,std::wstring_view)noexcept;
    [[nodiscard]] std::optional<CrashJob> take_crash()noexcept;
    [[nodiscard]] bool finish_crash(std::uint64_t,const p::d::CrashSummary&)noexcept;
    [[nodiscard]] bool dialog_message(MSG&)noexcept;
};
}
