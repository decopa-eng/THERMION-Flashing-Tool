#pragma once
// Private M07 host model, no physical I/O or payload bootstrap.
#include <thermion/core/core.hpp>
#include <array>
#include <memory>
namespace thermion::protocol::optimization {
enum class Error { invalid, denied, stale, retired, cancelled, timeout, regression, allocation };
template<class T>using Result=std::expected<T,Error>;
enum class Engine { rom, stub };
enum class Evidence { unknown, no, yes };
struct Facts {Evidence security{},geometry{},identity{},isolation{},link_profile{};};
inline constexpr bool stub_admitted=false;
// Host capability projection only: no native provider is granted authority.
enum class EngineAvailability { rom_host_model_only, stub_reference_only, unsupported };
[[nodiscard]] constexpr EngineAvailability availability(Engine engine)noexcept{
    switch(engine){
    case Engine::rom:return EngineAvailability::rom_host_model_only;
    case Engine::stub:return EngineAvailability::stub_reference_only;
    default:return EngineAvailability::unsupported;
    }
}
inline constexpr std::array<std::uint32_t,3> rates{115200,230400,460800};
class Proposal final{
    friend class Negotiation;
    Proposal(std::uint32_t b,std::uint64_t g,std::shared_ptr<const int> owner)noexcept:baud_(b),generation_(g),owner_(std::move(owner)){}
    std::uint32_t baud_;std::uint64_t generation_;std::shared_ptr<const int> owner_;
public:
    [[nodiscard]] std::uint32_t baud()const noexcept{return baud_;}
    [[nodiscard]] std::uint64_t generation()const noexcept{return generation_;}
};
class Negotiation final{
public:
    Negotiation()=default;
    Negotiation(const Negotiation&)=delete;Negotiation& operator=(const Negotiation&)=delete;
    [[nodiscard]] Result<Proposal> begin(Engine,Facts,std::uint64_t generation,unsigned rate_index,
        core::Tick now,core::Tick duration,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<std::uint32_t> confirm(Proposal,std::uint64_t live_generation,Evidence exact_reply,
        Evidence independent_probe,core::Tick now)noexcept;
    void invalidate()noexcept{retired_=true;}
private:
    std::shared_ptr<const int> owner_;
    std::uint32_t baud_{};std::uint64_t generation_{};
    core::CancellationToken token_{};
    core::Tick start_{},end_{};
    bool begun_{},retired_{};
};
// One independent RFC1950 stream, bounded to 4096 synthetic input bytes.
// Encoder only: no arbitrary external compressed input or decoder.
inline constexpr std::size_t input_cap=4096, output_cap=input_cap+11;
struct Encoded {std::array<std::byte,output_cap> data{};std::size_t size{};bool compressed{};};
[[nodiscard]] Result<Encoded> encode(std::span<const std::byte>,const core::CancellationToken&)noexcept;
}
