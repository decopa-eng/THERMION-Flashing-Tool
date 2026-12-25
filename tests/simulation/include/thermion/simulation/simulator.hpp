#pragma once
// T01 only. Synthetic identities and sessions cannot be used as M09 permits.
#include <thermion/core/core.hpp>
#include <array>
#include <memory>
#include <vector>

namespace thermion::simulation {
using Bytes=std::span<const std::byte>;
enum class Error { invalid, bounds, stale, offline, exhausted, allocation, needs_erase,
    timeout, disconnected, mismatch, cancelled, clock_overflow };
template<class T> using Result=std::expected<T,Error>;
struct Profile {
    std::uint64_t identity{};
    std::uint32_t geometry{}, erase_size{}, write_limit{}, page_size{};
};
enum class Fault : std::uint8_t { timeout_before, ack_without_effect, partial_disconnect,
    complete_disconnect, corrupt_read, disconnect_before };
struct Scheduled {std::uint64_t ordinal{};Fault fault{};std::uint32_t prefix{};};
class VirtualClock final:public core::Clock {
public:
    explicit VirtualClock(core::Tick initial=0) noexcept:now_(initial){}
    core::Result<core::Tick> now() const noexcept override{return now_;}
    [[nodiscard]] Result<void> advance(core::Tick delta) noexcept;
private:core::Tick now_;
};
class Flash final {
public:
    class Session final {
        friend class Flash;
        Session(const Flash* owner,std::uint64_t generation) noexcept:owner_(owner),generation_(generation){}
        const Flash* owner_;
        std::uint64_t generation_;
    public:
        [[nodiscard]] std::uint64_t generation()const noexcept{return generation_;}
    };
    Flash(const Flash&)=delete;Flash& operator=(const Flash&)=delete;
    Flash(Flash&&)=delete;Flash& operator=(Flash&&)=delete;
    [[nodiscard]] static Result<std::unique_ptr<Flash>> create(Profile,Bytes initial,
        std::span<const Scheduled> schedule={}) noexcept;
    [[nodiscard]] Result<Session> connect() noexcept;
    void disconnect() noexcept{connected_=false;}
    [[nodiscard]] Profile profile()const noexcept{return profile_;}
    [[nodiscard]] std::uint64_t attempts()const noexcept{return attempts_;}
    [[nodiscard]] Result<void> read(Session,std::uint32_t,std::span<std::byte>,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<void> erase(Session,std::uint32_t,std::uint32_t,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<void> write(Session,std::uint32_t,Bytes,const core::CancellationToken&) noexcept;
private:
    Flash(Profile p,std::vector<std::byte>&& b,std::span<const Scheduled> schedule) noexcept;
    [[nodiscard]] Result<void> session(Session,const core::CancellationToken&)const noexcept;
    [[nodiscard]] Result<const Scheduled*> next() noexcept;
    Profile profile_;
    std::vector<std::byte> bytes_;
    std::array<Scheduled,64> schedule_{};
    std::size_t schedule_count_{},cursor_{};
    std::uint64_t generation_{},attempts_{};
    bool connected_{};
};
// Scripted byte transport is intentionally not an ESP ROM implementation.
// One request at a time; bounded frames; virtual-time delivery and partial reads.
inline constexpr std::size_t frame_cap=256,script_cap=16;
struct Frame {
    std::array<std::byte,frame_cap> data{};
    std::size_t size{};
};
struct Exchange {Frame request{},reply{};core::Tick delay{};bool drop{},disconnect{};};
class Wire final {
public:
    class Session final {
        friend class Wire;
        Session(const Wire* owner,std::uint64_t generation) noexcept:owner_(owner),generation_(generation){}
        const Wire* owner_;
        std::uint64_t generation_;
    public:
        [[nodiscard]] std::uint64_t generation()const noexcept{return generation_;}
    };
    Wire(const Wire&)=delete;Wire& operator=(const Wire&)=delete;
    Wire(Wire&&)=delete;Wire& operator=(Wire&&)=delete;
    [[nodiscard]] static Result<std::unique_ptr<Wire>> create(std::span<const Exchange>) noexcept;
    [[nodiscard]] Result<Session> connect() noexcept;
    void disconnect() noexcept;
    [[nodiscard]] Result<void> send(Session,Bytes,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<std::size_t> receive(Session,std::span<std::byte>,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<void> advance(core::Tick delta) noexcept{return clock_.advance(delta);}
    [[nodiscard]] core::Tick now()const noexcept{return *clock_.now();}
    [[nodiscard]] std::size_t consumed()const noexcept{return cursor_;}
private:
    explicit Wire(std::span<const Exchange>) noexcept;
    [[nodiscard]] Result<void> session(Session,const core::CancellationToken&)const noexcept;
    std::array<Exchange,script_cap> script_{};
    std::size_t count_{},cursor_{},position_{};
    VirtualClock clock_{};
    core::Tick ready_{};
    std::uint64_t generation_{};
    bool connected_{},pending_{};
};
}
