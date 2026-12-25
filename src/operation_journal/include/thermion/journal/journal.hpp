#pragma once
#include <thermion/core/core.hpp>
#include <thermion/platform/sha256.hpp>
#include <array>
#include <memory>
namespace thermion::journal {
using Digest=platform::Sha256;
inline constexpr std::size_t record_bytes=224,max_steps=1024,max_records=2*max_steps+2;
enum class Error { invalid, denied, io, corrupt, uncertain, retired, cancelled, allocation };
template<class T>using Result=std::expected<T,Error>;
enum class Phase : std::uint8_t { planned=1,intent=2,verified=3,complete=4 };
struct Binding {
    std::uint64_t device{},generation{},operation{};
    std::uint32_t steps{};
    Digest plan{},backup{};
    bool operator==(const Binding&)const noexcept=default;
};
struct Step {std::uint32_t index{},offset{},length{};Digest expected{};bool operator==(const Step&)const noexcept=default;};
struct Facts {bool local{},restricted{},exclusive{},durable{};};
using Record=std::array<std::byte,record_bytes>;
// Serialized trusted synthetic adapter; append never overwrites; flush must
// cover all prior appended bytes. Failed create owns no stream. No native I/O.
class Store {
public:
    virtual ~Store()=default;
    virtual Facts facts()const noexcept=0;
    virtual Result<void> create_new(std::uint64_t operation)noexcept=0;
    virtual Result<std::size_t> size()const noexcept=0;
    virtual Result<std::size_t> append(std::span<const std::byte>)noexcept=0;
    virtual Result<void> flush()noexcept=0;
    virtual Result<std::size_t> read(std::size_t,std::span<std::byte>)noexcept=0;
};
// Independently trusted synthetic model; no physical permit issued here.
class Verifier {
public:
    virtual ~Verifier()=default;
    virtual bool live(const Binding&)const noexcept=0;
    virtual bool planned(const Binding&,const Step&)const noexcept=0;
    virtual bool readback(const Binding&,const Step&,const Digest&)const noexcept=0;
};
struct Review {Phase last{};std::uint32_t verified_steps{};bool pending_intent{};bool recovery_review_required{true};};
// Historical inspection only, including completed records. No writer reopening.
[[nodiscard]] Result<Review> inspect(const Binding&,Store&,const core::CancellationToken&)noexcept;
class Writer final {
public:
    Writer(const Writer&)=delete;Writer& operator=(const Writer&)=delete;
    [[nodiscard]] static Result<std::unique_ptr<Writer>> create(Binding,Store&,const Verifier&,const core::CancellationToken&)noexcept;
    [[nodiscard]] bool initial(const Binding& b,const Digest& head)const noexcept{return !retired_&&sequence_==1&&!has_intent_&&b_==b&&previous_==head;}
    [[nodiscard]] Digest head()const noexcept{return previous_;}
    void retire()noexcept{retired_=true;}
    [[nodiscard]] Result<void> check_pending(const Step&)noexcept;
    [[nodiscard]] Result<void> intent(Step)noexcept;
    [[nodiscard]] Result<void> verified(const Digest&)noexcept;
    [[nodiscard]] Result<void> complete()noexcept;
private:
    Writer(Binding b,Store& s,const Verifier& v,core::CancellationToken t)noexcept:b_(b),s_(s),v_(v),token_(std::move(t)){}
    Result<void> check()noexcept;
    Result<void> persist(Phase,const Step&)noexcept;
    Binding b_;Store& s_;const Verifier& v_;core::CancellationToken token_;
    Digest previous_{};Step pending_{};std::uint32_t sequence_{},done_{};
    bool has_intent_{},retired_{};
};
}
