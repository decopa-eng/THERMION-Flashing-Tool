#pragma once
#include <thermion/core/core.hpp>
#include <thermion/platform/sha256.hpp>
namespace thermion::verification {
using Digest=platform::Sha256;
inline constexpr std::uint32_t geometry=0x400000,sector=4096,chunk=65536,no_offset=0xffffffffu;
enum class History : std::uint8_t {unknown,no_mutation,reconciled};
enum class Status : std::uint8_t {uncertain,mismatch,exact,no_write};
enum class Reason : std::uint8_t {none,invalid,unqualified,cancelled,expired,clock,io,short_read,unknown_history};
struct Binding {
    std::uint64_t device{},generation{},operation{},reader{};
    std::uint32_t capacity{};
    core::Tick expires{};
    Digest plan{},before{},after{};
    History history{};
    bool operator==(const Binding&)const noexcept=default;
};
// Trusted serialized host adapters; read must return within qualified deadline,
// never retain spans or perform mutation. No physical implementation is admitted.
class ReadModel {
public:
    virtual ~ReadModel()=default;
    [[nodiscard]] virtual bool qualified(const Binding&)const noexcept=0;
    [[nodiscard]] virtual core::Result<std::size_t> read(const Binding&,std::uint32_t,std::span<std::byte>)noexcept=0;
};
class EvidenceModel {
public:
    virtual ~EvidenceModel()=default;
    // Independently establish binding, immutable expected plan and backup,
// read path independence and history; caller assertions alone are insufficient.
    [[nodiscard]] virtual bool accept(const Binding&)const noexcept=0;
};
struct Report {
    Status status{Status::uncertain};
    Reason reason{Reason::none};
    std::uint32_t compared{},changed_mismatches{},retained_mismatches{},mismatched_sectors{},first_mismatch{no_offset};
    bool full_match{};
    Digest matched_digest{}; // valid only when full_match is true
};
// Descriptive host evidence only, never a permit. Borrowed owners must remain
// alive, unchanged and unmoved for this serialized call.
[[nodiscard]] Report verify(Binding,const core::OwnedBytes& before,const core::OwnedBytes& expected,
    ReadModel&,const EvidenceModel&,const core::Clock&,const core::CancellationToken&)noexcept;
}
