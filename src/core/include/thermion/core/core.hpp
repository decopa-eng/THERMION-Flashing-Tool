#pragma once
// M01 core v1: pure values and bounded ownership, not device authority.
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <new>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <type_traits>
#include <utility>
#include <vector>

namespace thermion::core {
inline constexpr std::uint32_t contract_version = 1;
enum class Error : std::uint8_t {
    invalid_argument, overflow, underflow, out_of_bounds,
    limit_exceeded, allocation_failed, cancelled, clock_regression
};
template<class T> using Result = std::expected<T, Error>;
template<class T>
concept Unsigned = std::unsigned_integral<T> && std::same_as<T, std::remove_cv_t<T>> && !std::same_as<T, bool>;

template<Unsigned T>
[[nodiscard]] constexpr Result<T> add(T a, T b) noexcept {
    if (b > std::numeric_limits<T>::max() - a)
        return std::unexpected(Error::overflow);
    return static_cast<T>(a + b);
}
template<Unsigned T>
[[nodiscard]] constexpr Result<T> sub(T a, T b) noexcept {
    if (b > a) return std::unexpected(Error::underflow);
    return static_cast<T>(a - b);
}
template<Unsigned T>
[[nodiscard]] constexpr Result<T> mul(T a, T b) noexcept {
    if (a != 0 && b > std::numeric_limits<T>::max() / a)
        return std::unexpected(Error::overflow);
    return static_cast<T>(a * b);
}
template<Unsigned To, Unsigned From>
[[nodiscard]] constexpr Result<To> narrow(From value) noexcept {
    if constexpr (std::numeric_limits<To>::digits < std::numeric_limits<From>::digits) {
        if (value > static_cast<From>(std::numeric_limits<To>::max()))
            return std::unexpected(Error::overflow);
    }
    return static_cast<To>(value);
}
template<Unsigned T>
[[nodiscard]] constexpr Result<T> align_up(T value, T alignment) noexcept {
    if (alignment == 0) return std::unexpected(Error::invalid_argument);
    const auto rem = static_cast<T>(value % alignment);
    if (rem == 0) return value;
    return add(value, static_cast<T>(alignment - rem));
}
template<Unsigned T>
[[nodiscard]] constexpr Result<T> align_down(T value, T alignment) noexcept {
    if (alignment == 0) return std::unexpected(Error::invalid_argument);
    return static_cast<T>(value - value % alignment);
}

// Half-open range [begin,end), including an empty range at the bound.
// The caller supplies a qualified logical limit; this is not a flash permit.
class ByteRange final {
public:
    [[nodiscard]] static constexpr Result<ByteRange>
    make(std::uint64_t begin, std::uint64_t size, std::uint64_t limit) noexcept {
        if (begin > limit || size > limit - begin)
            return std::unexpected(Error::out_of_bounds);
        return ByteRange(begin, begin + size);
    }
    [[nodiscard]] constexpr std::uint64_t begin() const noexcept { return begin_; }
    [[nodiscard]] constexpr std::uint64_t end() const noexcept { return end_; }
    [[nodiscard]] constexpr std::uint64_t size() const noexcept { return end_ - begin_; }
    [[nodiscard]] constexpr bool contains(ByteRange other) const noexcept {
        return other.begin_ >= begin_ && other.end_ <= end_;
    }
    [[nodiscard]] constexpr bool overlaps(ByteRange other) const noexcept {
        return begin_ < end_ && other.begin_ < other.end_ &&
               begin_ < other.end_ && other.begin_ < end_;
    }
private:
    constexpr ByteRange(std::uint64_t b, std::uint64_t e) noexcept : begin_(b), end_(e) {}
    std::uint64_t begin_, end_;
};

// Owns an independent, bounded byte copy. Borrowed views require a live,
// unmoved owner; no mutable view or rvalue view. No automatic zeroization.
class OwnedBytes final {
public:
    OwnedBytes(const OwnedBytes&) = delete;
    OwnedBytes& operator=(const OwnedBytes&) = delete;
    OwnedBytes(OwnedBytes&&) noexcept = default;
    OwnedBytes& operator=(OwnedBytes&&) = delete;
    [[nodiscard]] static Result<OwnedBytes>
    copy_of(std::span<const std::byte> input, std::size_t cap) noexcept {
        if (input.size() > cap || input.size() > std::vector<std::byte>{}.max_size())
            return std::unexpected(Error::limit_exceeded);
        try {
            std::vector<std::byte> data;
            if (!input.empty()) data.assign(input.begin(), input.end());
            return OwnedBytes(std::move(data));
        } catch (const std::bad_alloc&) {
            return std::unexpected(Error::allocation_failed);
        } catch (const std::length_error&) {
            return std::unexpected(Error::limit_exceeded);
        }
    }
    [[nodiscard]] std::span<const std::byte> view() const & noexcept { return data_; }
    std::span<const std::byte> view() const && = delete;
private:
    explicit OwnedBytes(std::vector<std::byte>&& data) noexcept : data_(std::move(data)) {}
    std::vector<std::byte> data_;
};

class CancellationSource;
class CancellationToken final {
public:
    CancellationToken() noexcept = default;
    // Missing, moved-from or orphaned token fails closed.
    [[nodiscard]] bool cancelled() const noexcept {
        return !token_.stop_possible() || token_.stop_requested();
    }
private:
    friend class CancellationSource;
    explicit CancellationToken(std::stop_token token) noexcept : token_(std::move(token)) {}
    std::stop_token token_;
};
class CancellationSource final {
public:
    CancellationSource(const CancellationSource&) = delete;
    CancellationSource& operator=(const CancellationSource&) = delete;
    CancellationSource(CancellationSource&&) noexcept = default;
    CancellationSource& operator=(CancellationSource&&) = delete;
    [[nodiscard]] static Result<CancellationSource> create() noexcept {
        try { return CancellationSource(std::stop_source{}); }
        catch (const std::bad_alloc&) { return std::unexpected(Error::allocation_failed); }
    }
    [[nodiscard]] CancellationToken token() const noexcept {
        return CancellationToken(source_.get_token());
    }
    [[nodiscard]] bool request_cancel() noexcept { return source_.request_stop(); }
private:
    explicit CancellationSource(std::stop_source source) noexcept : source_(std::move(source)) {}
    std::stop_source source_;
};

// Tick units: microseconds from a single injected monotonic clock domain.
// No platform clock, sleeps or I/O in M01.
using Tick = std::uint64_t;
class Clock {
public:
    virtual ~Clock() = default;
    [[nodiscard]] virtual Result<Tick> now() const noexcept = 0;
};
class Deadline final {
public:
    [[nodiscard]] static constexpr Result<Deadline> make(Tick start, Tick duration) noexcept {
        const auto end = add(start, duration);
        if (!end) return std::unexpected(end.error());
        return Deadline(start, *end);
    }
    [[nodiscard]] constexpr Result<Tick> remaining(Tick now) const noexcept {
        if (now < start_) return std::unexpected(Error::clock_regression);
        return now >= end_ ? Tick{0} : end_ - now;
    }
    [[nodiscard]] constexpr Tick start() const noexcept { return start_; }
    [[nodiscard]] constexpr Tick end() const noexcept { return end_; }
private:
    constexpr Deadline(Tick start, Tick end) noexcept : start_(start), end_(end) {}
    Tick start_, end_;
};

// Tracks the latest observation in one clock domain, detecting regressions
// even after the starting tick. Caller serializes access; no hidden clock.
class ClockCursor final {
public:
    explicit constexpr ClockCursor(Tick first) noexcept : last_(first) {}
    [[nodiscard]] Result<Tick> sample(const Clock& clock) noexcept {
        const auto n = clock.now();
        if (!n) return std::unexpected(n.error());
        if (*n < last_) return std::unexpected(Error::clock_regression);
        last_ = *n;
        return last_;
    }
private:
    Tick last_;
};
} // namespace thermion::core
