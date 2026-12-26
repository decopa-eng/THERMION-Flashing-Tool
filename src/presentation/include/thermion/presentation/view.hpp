#pragma once
#include <thermion/workflow/display.hpp>
#include <string_view>
namespace thermion::presentation {
namespace d=workflow::display;
enum class Language : std::uint8_t {en,tr};
enum class Mode : std::uint8_t {basic,expert};
enum class Update : std::uint8_t {accepted,stale,rejected};
enum class Help : std::uint8_t {idle,wait,review,isolate,check_connection,check_package,inspect_history,recovery,done,stream_error,count};
struct Text {std::wstring_view visible,accessible;};
[[nodiscard]] Text label(Language,d::Phase)noexcept;
[[nodiscard]] Text help(Language,Help)noexcept;
[[nodiscard]] Text fact(Language,d::Fact)noexcept;
[[nodiscard]] Text mark(Language,d::Mark)noexcept;
inline constexpr std::size_t timeline_cap=64;
struct Timeline {std::uint64_t sequence,generation;d::Phase phase;};
struct View {
    bool available{},stream_error{};
    Mode mode{Mode::basic};Language language{Language::en};
    d::Phase phase{d::Phase::idle};
    d::Fact connected{},package_trusted{},isolated{},preflight{};
    d::Storage storage{};d::Boot boot{};
    d::FlashMap map{};
    std::optional<std::uint32_t> planned,reconciled;
    std::optional<std::uint64_t> transferred,bytes_per_second;
    std::optional<d::Diagnostic> diagnostic;
    std::optional<d::ReportSummary> report;
    std::optional<d::CrashSummary> crash;
    Help guidance{Help::idle};
    // UI requests review/cancel only; never enables physical mutation/reset.
    bool review_request{},cancel_request{};
    bool operator==(const View&)const noexcept=default;
};
class Model final {
    d::Frame last_{};
    bool has_{},fault_{};
    Mode mode_{Mode::basic};Language lang_{Language::en};
    std::array<Timeline,timeline_cap> timeline_{};
    std::size_t used_{};
    std::optional<d::Transfer> high_;
    std::optional<std::uint64_t> rate_;
public:
    [[nodiscard]] Update ingest(const d::Frame&)noexcept;
    [[nodiscard]] bool preferences(Mode,Language)noexcept;
    [[nodiscard]] View view()const noexcept;
    [[nodiscard]] std::span<const Timeline> timeline()const & noexcept{return std::span(timeline_).first(used_);}
    std::span<const Timeline> timeline()const &&=delete;
};
}
