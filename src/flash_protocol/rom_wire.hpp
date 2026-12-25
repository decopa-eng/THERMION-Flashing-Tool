#pragma once
// M07-private wire model. No native transport, no callable physical provider.
#include <thermion/core/core.hpp>
#include <array>
namespace thermion::protocol::rom {
enum class Error { invalid, denied, malformed, oversize, unexpected, status, timeout, cancelled, regression, retired, incomplete };
template<class T> using Result=std::expected<T,Error>;
enum class Kind { sync, security, read };
enum class Claim { unknown, no, yes };
struct ReadFacts { Claim normal_rom{}, unrestricted{}, geometry_verified{}; std::uint32_t geometry{}; };
inline constexpr std::size_t frame_cap=76, wire_cap=2*frame_cap+2;
struct Packet {std::array<std::byte,wire_cap> bytes{};std::size_t size{};};
struct Reply {
    std::array<std::byte,64> data{};
    std::size_t size{};
    std::uint32_t value{};
};
class Exchange final {
public:
    Exchange(const Exchange&)=delete;Exchange& operator=(const Exchange&)=delete;
    Exchange(Exchange&&)=delete;Exchange& operator=(Exchange&&)=delete;
    Exchange()=default;
    [[nodiscard]] Result<Packet> sync(core::Tick,core::Tick,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<Packet> security(core::Tick,core::Tick,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<Packet> read(ReadFacts,std::uint32_t offset,std::uint32_t length,
        core::Tick,core::Tick,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<void> feed(std::span<const std::byte>,core::Tick) noexcept;
    [[nodiscard]] Result<Reply> finish(core::Tick) noexcept;
private:
    [[nodiscard]] Result<Packet> begin(Kind,std::span<const std::byte>,std::size_t,core::Tick,core::Tick,const core::CancellationToken&) noexcept;
    [[nodiscard]] Result<void> check(core::Tick) noexcept;
    [[nodiscard]] Result<void> frame() noexcept;
    [[nodiscard]] Result<void> fail(Error) noexcept;
    std::array<std::byte,frame_cap> raw_{};
    Reply reply_{};
    core::CancellationToken token_{};
    core::Tick last_{},deadline_{};
    std::size_t used_{},wire_seen_{},logical_{},count_{};
    Kind kind_{};
    bool started_{},retired_{},inside_{},escape_{};
};
}
