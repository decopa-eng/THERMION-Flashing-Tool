#pragma once
#include <thermion/core/core.hpp>
#include <thermion/platform/sha256.hpp>
#include <array>
namespace thermion::backup {
inline constexpr std::uint32_t geometry=0x400000,chunk=65536;
inline constexpr std::size_t max_ranges=16,header_bytes=192,record_cap=geometry+header_bytes;
enum class Error {invalid,unqualified,stale,cancelled,no_space,collision,io,integrity,uncertain,allocation};
template<class T>using Result=std::expected<T,Error>;
enum class Kind : std::uint8_t {pre_operation_full,partial_recovery_full,selected};
struct Identity {std::uint64_t device{},board{},provider{},generation{},operation{};std::uint32_t capacity{};bool operator==(const Identity&)const noexcept=default;};
struct Range {std::uint32_t offset{},length{};bool operator==(const Range&)const noexcept=default;};
struct Request {Identity identity;std::uint64_t record{};Kind kind{};std::span<const Range> ranges;};
// Host model only: trusted, serialized, nonreentrant adapters. Calls must not retain spans.
// No implementation for physical readback or production Windows vault is admitted.
class ReadModel {
public:
    virtual ~ReadModel()=default;
    [[nodiscard]] virtual bool qualified(const Identity&,Kind)const noexcept=0;
    [[nodiscard]] virtual Result<std::size_t> read(const Identity&,std::uint32_t,std::span<std::byte>)noexcept=0;
};
struct StorageFacts {bool local{},restricted{},no_reparse{},durable{},exclusive{};};
class StoreModel {
public:
    virtual ~StoreModel()=default;
    [[nodiscard]] virtual StorageFacts facts()const noexcept=0;
    [[nodiscard]] virtual Result<std::uint64_t> free_bytes()const noexcept=0;
    // Exclusive create-new staging. On failure no owned staging transaction.
    [[nodiscard]] virtual Result<void> begin(std::uint64_t,std::size_t)noexcept=0;
    [[nodiscard]] virtual Result<std::size_t> append(std::span<const std::byte>)noexcept=0;
    [[nodiscard]] virtual Result<void> seal()noexcept=0;
    [[nodiscard]] virtual Result<std::size_t> staged_size()const noexcept=0;
    [[nodiscard]] virtual Result<std::size_t> read_staged(std::size_t,std::span<std::byte>)noexcept=0;
    // Atomic create-new publication, never replace existing objects.
    // On any failure, publication may be uncertain; never delete published objects.
    [[nodiscard]] virtual Result<void> publish_new()noexcept=0;
    virtual void abandon_staging()noexcept=0;
    [[nodiscard]] virtual Result<std::size_t> committed_size(std::uint64_t)const noexcept=0;
    [[nodiscard]] virtual Result<std::size_t> read_committed(std::uint64_t,std::size_t,std::span<std::byte>)noexcept=0;
};
class Receipt final{
    friend Result<Receipt> capture(const Request&,ReadModel&,StoreModel&,const core::CancellationToken&)noexcept;
    Receipt(Identity id,std::uint64_t record,Kind kind,std::size_t length,platform::Sha256 digest)noexcept:
        identity_(id),record_(record),kind_(kind),length_(length),digest_(digest){}
    Identity identity_;
    std::uint64_t record_;
    Kind kind_;
    std::size_t length_;
    platform::Sha256 digest_;
public:
    [[nodiscard]] const Identity& identity()const noexcept{return identity_;}
    [[nodiscard]] std::uint64_t record()const noexcept{return record_;}
    [[nodiscard]] Kind kind()const noexcept{return kind_;}
    [[nodiscard]] std::size_t bytes()const noexcept{return length_;}
    [[nodiscard]] const platform::Sha256& digest()const noexcept{return digest_;}
    // Descriptive host-model eligibility only; never physical authority.
    [[nodiscard]] bool pre_operation_full()const noexcept{return kind_==Kind::pre_operation_full;}
};
[[nodiscard]] Result<Receipt> capture(const Request&,ReadModel&,StoreModel&,const core::CancellationToken&)noexcept;
// Load only a full, independently digest-checked committed record; no write authority.
[[nodiscard]] Result<core::OwnedBytes> load_full(const Receipt&,StoreModel&,const core::CancellationToken&)noexcept;
// Offline, descriptive comparisons; never restoration or mutation authority.
struct Comparison {
    platform::Sha256 left{},right{};
    std::uint32_t changed_bytes{},changed_sectors{},first_difference{0xffffffffu};
};
[[nodiscard]] Result<platform::Sha256> fingerprint(const core::OwnedBytes&,const core::CancellationToken&)noexcept;
// Bounded borrowed offline sample (1..geometry bytes); descriptive digest only.
// The caller must keep the bytes stable during the call. No receipt or authority.
[[nodiscard]] Result<platform::Sha256> fingerprint_sample(std::span<const std::byte>,const core::CancellationToken&)noexcept;
[[nodiscard]] Result<Comparison> compare_images(const core::OwnedBytes&,const core::OwnedBytes&,const core::CancellationToken&)noexcept;
[[nodiscard]] Result<Comparison> compare_full(const Receipt&,StoreModel&,const Receipt&,StoreModel&,const core::CancellationToken&)noexcept;
[[nodiscard]] Result<void> recheck(const Receipt&,StoreModel&,const core::CancellationToken&)noexcept;
}
