#pragma once
#include <thermion/core/core.hpp>
#include <thermion/platform/port_inventory.hpp>
#include <string_view>
#include <memory>
namespace thermion::discovery {
inline constexpr unsigned contract_version=1;
enum class Error { invalid, incomplete, ambiguous, absent, stale, exhausted, allocation, cancelled };
template<class T>using Result=std::expected<T,Error>;
class Candidate final {
    friend class Tracker;
    Candidate(std::wstring id,std::uint16_t port,std::uint64_t gen,std::shared_ptr<const int> owner) noexcept:
        instance_(std::move(id)),port_(port),generation_(gen),owner_(std::move(owner)){}
    std::wstring instance_;
    std::uint16_t port_;
    std::uint64_t generation_;
    std::shared_ptr<const int> owner_;
public:
    [[nodiscard]] const std::wstring& instance() const & noexcept{return instance_;}
    const std::wstring& instance() const &&=delete;
    [[nodiscard]] std::uint16_t port()const noexcept{return port_;}
    [[nodiscard]] std::uint64_t generation()const noexcept{return generation_;}
    bool operator==(const Candidate&) const=default;
};
[[nodiscard]] Result<std::uint16_t> parse_com(std::wstring_view) noexcept;
// Snapshot candidate only, never a physical identity or lease.
class Tracker final {
public:
    Tracker()=default;
    Tracker(const Tracker&)=delete;Tracker& operator=(const Tracker&)=delete;
    Tracker(Tracker&&)=delete;Tracker& operator=(Tracker&&)=delete;
    // On any arrival/removal/change hint, invalidate immediately; caller then
    // supplies a fresh complete scan. No polling thread or callback owns this object.
    void invalidate() noexcept;
    [[nodiscard]] Result<std::uint64_t> begin_scan() noexcept;
    [[nodiscard]] Result<void> finish_scan(std::uint64_t scan,const platform::Inventory&,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<Candidate> candidate(std::uint16_t port,std::uint64_t generation) const noexcept;
    [[nodiscard]] bool current(const Candidate&) const noexcept;
    [[nodiscard]] bool ready() const noexcept{return ready_;}
    [[nodiscard]] std::uint64_t generation()const noexcept{return generation_;}
    [[nodiscard]] std::size_t count()const noexcept{return ready_?rows_.size():0;}
private:
    std::vector<Candidate> rows_;
    std::shared_ptr<const int> identity_;
    std::uint64_t generation_{};
    bool ready_{},exhausted_{},pending_{};
};
}
