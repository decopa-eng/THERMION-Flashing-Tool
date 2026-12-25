#pragma once
#include <thermion/discovery/discovery.hpp>
#include <thermion/protocol/session_model.hpp>
#include <optional>
#include <memory>
namespace thermion::session {
enum class Error { invalid, busy, stale, denied, expired, cancelled, clock_regression, mismatch, provider, allocation, exhausted };
template<class T>using Result=std::expected<T,Error>;
enum class Verdict : std::uint8_t { unknown, no, yes };
struct OpenEvidence {
    discovery::Candidate candidate;
    protocol::Passport expected;
    Verdict isolation{},open_close_profile{},exclusive{},consent{};
    std::uint64_t operation{};
    core::Tick expires{};
};
struct BootEvidence {
    discovery::Candidate candidate;
    protocol::Passport expected;
    std::uint64_t operation{},generation{};
    Verdict isolation{},reset_profile{},explicit_consent{};
    core::Tick expires{};
};
// Synthetic trust injection only. No production verifier or physical admission.
class ModelVerifier {
public:
    virtual ~ModelVerifier()=default;
    [[nodiscard]] virtual bool accept(const OpenEvidence&)const noexcept=0;
    [[nodiscard]] virtual bool accept(const BootEvidence&)const noexcept=0;
};
class Broker final {
    struct Identity{};
public:
    class Lease final {
        friend class Broker;
        Lease(std::shared_ptr<const Identity> owner,std::uint64_t generation)noexcept:owner_(std::move(owner)),generation_(generation){}
        std::shared_ptr<const Identity> owner_;
        std::uint64_t generation_;
    public:
        Lease(const Lease&)=delete;Lease& operator=(const Lease&)=delete;
        Lease(Lease&&)noexcept=default;Lease& operator=(Lease&&)=delete;
        [[nodiscard]] std::uint64_t generation()const noexcept{return generation_;}
    };
    Broker(const Broker&)=delete;Broker& operator=(const Broker&)=delete;
    Broker(Broker&&)=delete;Broker& operator=(Broker&&)=delete;
    ~Broker();
    [[nodiscard]] static Result<std::unique_ptr<Broker>> create(const discovery::Tracker&,
        std::unique_ptr<protocol::SessionModel>,const ModelVerifier&)noexcept;
    [[nodiscard]] Result<Lease> acquire(const OpenEvidence&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<protocol::Passport> inspect(const Lease&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<void> enter_boot(const Lease&,const BootEvidence&,core::Tick,const core::CancellationToken&)noexcept;
    [[nodiscard]] Result<void> release(const Lease&)noexcept;
    void invalidate()noexcept;
    [[nodiscard]] bool locked()const noexcept{return active_.has_value();}
private:
    Broker(const discovery::Tracker& tracker,std::unique_ptr<protocol::SessionModel> provider,
        const ModelVerifier& verifier,std::shared_ptr<const Identity> id)noexcept:
        tracker_(tracker),provider_(std::move(provider)),verifier_(verifier),identity_(std::move(id)){}
    [[nodiscard]] bool owns(const Lease&)const noexcept;
    [[nodiscard]] Result<void> check(const Lease&,core::Tick,const core::CancellationToken&)noexcept;
    const discovery::Tracker& tracker_;
    std::unique_ptr<protocol::SessionModel> provider_;
    const ModelVerifier& verifier_;
    std::shared_ptr<const Identity> identity_;
    std::optional<OpenEvidence> active_;
    std::uint64_t generation_{},last_operation_{},last_scan_{};
    core::CancellationToken session_token_;
    core::Tick last_{};
    bool opened_{};
};
}
