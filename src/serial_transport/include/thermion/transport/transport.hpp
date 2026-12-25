#pragma once
#include <thermion/core/core.hpp>
#include <array>
#include <memory>

namespace thermion::transport {
inline constexpr unsigned contract_version=1;
inline constexpr std::size_t buffer_limit=4096;
enum class Direction { read, write };
enum class CompletionKind { pending, success, aborted, removed, failed };
struct Completion { CompletionKind kind; std::size_t bytes{}; };
// Trusted backend contract: pending borrows the exact buffer until a terminal
// completion. Cancel is a request only. wait_terminal must never return pending.
// Single serialized caller, one outstanding operation, no callback or worker.
class Backend {
public:
    virtual ~Backend()=default;
    [[nodiscard]] virtual Completion start(Direction,std::span<std::byte>)noexcept=0;
    [[nodiscard]] virtual Completion poll()noexcept=0;
    virtual void cancel()noexcept=0;
    [[nodiscard]] virtual Completion wait_terminal()noexcept=0;
};
enum class Error { invalid, busy, closed, cancelled, timeout, clock_regression, allocation,
    removed, io_failure, invalid_completion, short_write, line_control_denied };
template<class T>using Result=std::expected<T,Error>;
enum class State { idle, pending, draining, done, closed };
struct Outcome {
    Direction direction{};
    std::size_t bytes{};
    bool short_read{};
};
class Transport final {
public:
    Transport(const Transport&)=delete;Transport& operator=(const Transport&)=delete;
    Transport(Transport&&)=delete;Transport& operator=(Transport&&)=delete;
    ~Transport();
    [[nodiscard]] static Result<std::unique_ptr<Transport>> create(std::unique_ptr<Backend>)noexcept;
    [[nodiscard]] State state()const noexcept{return state_;}
    [[nodiscard]] Result<void> read(std::size_t size,core::Tick now,core::Tick duration,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<void> write(std::span<const std::byte>,core::Tick now,core::Tick duration,const core::CancellationToken&)noexcept;
    // Poll never blocks; caller supplies monotonic ticks and drives cancellation.
    void poll(core::Tick now)noexcept;
    void shutdown()noexcept;
    // Output is copied only for successful reads, after terminal completion.
    [[nodiscard]] Result<Outcome> take(std::span<std::byte> output={})noexcept;
    [[nodiscard]] Result<void> line_control()const noexcept{return std::unexpected(Error::line_control_denied);}
private:
    explicit Transport(std::unique_ptr<Backend> b)noexcept:backend_(std::move(b)){}
    [[nodiscard]] Result<void> begin(Direction,std::size_t,core::Tick,core::Tick,const core::CancellationToken&,std::span<const std::byte>)noexcept;
    void complete(Completion)noexcept;
    void request_cancel(Error)noexcept;
    std::array<std::byte,buffer_limit> buffer_{};
    std::unique_ptr<Backend> backend_;
    State state_{State::idle};
    Direction direction_{};
    std::size_t size_{},transferred_{};
    core::Tick last_{},deadline_{};
    core::CancellationToken token_;
    Error error_{Error::io_failure};
    bool failed_{},retire_{},shutdown_{};
};
}
