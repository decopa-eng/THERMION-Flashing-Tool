#pragma once
#include <thermion/journal/journal.hpp>
#include <array>
#include <optional>
#include <string>
namespace thermion::reporting {
inline constexpr std::size_t history_cap=64,export_cap=512;
enum class Error : std::uint8_t {invalid,denied,cancelled,full,missing,io,uncertain,allocation};
template<class T>using Result=std::expected<T,Error>;
enum class Storage : std::uint8_t {unknown,blocked,interrupted,flash_verified,no_write_verified};
enum class Boot : std::uint8_t {not_tested,unknown,observed};
enum class JournalState : std::uint8_t {not_supplied,unreadable,incomplete,complete};
struct Identity {std::uint64_t device{},generation{},operation{};bool operator==(const Identity&)const noexcept=default;};
struct Observation {
    Storage storage{Storage::unknown};
    Boot boot{Boot::not_tested};
    std::uint32_t planned_steps{};
    bool operator==(const Observation&)const noexcept=default;
};
// A separately trusted synthetic result witness; not physical admission.
class Witness {
public:
    virtual ~Witness()=default;
    virtual bool accept(const Identity&,const Observation&,const journal::Binding*)const noexcept=0;
};
struct JournalSource {const journal::Binding& binding;journal::Store& store;};
class Snapshot final {
    friend Result<Snapshot> project(Identity,Observation,const JournalSource*,const Witness&,const core::CancellationToken&)noexcept;
    Snapshot(Storage s,Boot b,JournalState j,std::uint32_t steps,std::uint32_t verified,bool pending)noexcept:
        storage_(s),boot_(b),journal_(j),steps_(steps),verified_(verified),pending_(pending){}
    Storage storage_;Boot boot_;JournalState journal_;
    std::uint32_t steps_,verified_;bool pending_;
public:
    [[nodiscard]] Storage storage()const noexcept{return storage_;}
    [[nodiscard]] Boot boot()const noexcept{return boot_;}
    [[nodiscard]] JournalState journal_state()const noexcept{return journal_;}
    [[nodiscard]] std::uint32_t planned_steps()const noexcept{return steps_;}
    [[nodiscard]] std::uint32_t verified_steps()const noexcept{return verified_;}
    [[nodiscard]] bool pending_intent()const noexcept{return pending_;}
};
// No arbitrary string, identity, digest, timestamp or address in a projection.
// Journal alone never establishes flash/boot success.
[[nodiscard]] Result<Snapshot> project(Identity,Observation,const JournalSource*,const Witness&,const core::CancellationToken&)noexcept;
class Entry final{
    friend class History;
    Entry(std::uint64_t n,const Snapshot& r)noexcept:sequence_(n),report_(r){}
    std::uint64_t sequence_;Snapshot report_;
public:
    [[nodiscard]] std::uint64_t sequence()const noexcept{return sequence_;}
    [[nodiscard]] const Snapshot& report()const noexcept{return report_;}
};
class History final{
    std::array<std::optional<Entry>,history_cap> entries_{};
    std::size_t used_{};
    std::uint64_t next_{1};
public:
    History()=default;History(const History&)=delete;History& operator=(const History&)=delete;
    [[nodiscard]] Result<std::uint64_t> append(const Snapshot&)noexcept;
    [[nodiscard]] Result<Entry> at(std::size_t)const noexcept;
    [[nodiscard]] std::size_t size()const noexcept{return used_;}
    // Explicit local history retention action only; never deletes a backup,
    // journal or previously exported record. Sequence numbers never reused.
    [[nodiscard]] Result<void> discard_oldest(std::size_t,bool approved)noexcept;
};
// Canonical fixed-schema redacted JSON; no caller-controlled strings.
[[nodiscard]] Result<std::string> serialize(const Entry&)noexcept;
struct Approval {std::uint64_t sequence{};platform::Sha256 digest{};core::Tick expires{};};
class ExportWitness{
public:
    virtual ~ExportWitness()=default;
    virtual bool accept(const Approval&)const noexcept=0;
};
struct Facts {bool local{},restricted{},no_reparse{},exclusive{},durable{};};
// Trusted serialized synthetic local sink. No caller path; adapter derives
// create-new name from history sequence, owns staging only on successful begin.
class Sink{
public:
    virtual ~Sink()=default;
    virtual Facts facts()const noexcept=0;
    virtual Result<void> begin(std::uint64_t sequence,std::size_t bytes)noexcept=0;
    virtual Result<std::size_t> append(std::span<const std::byte>)noexcept=0;
    virtual Result<void> seal()noexcept=0;
    virtual Result<std::size_t> staged_size()const noexcept=0;
    virtual Result<std::size_t> read_staged(std::span<std::byte>)noexcept=0;
    virtual Result<void> publish_new()noexcept=0;
    virtual void abandon_staging()noexcept=0;
    virtual Result<std::size_t> committed_size(std::uint64_t)const noexcept=0;
    virtual Result<std::size_t> read_committed(std::uint64_t,std::span<std::byte>)noexcept=0;
};
[[nodiscard]] Result<void> export_local(const Entry&,const Approval&,const ExportWitness&,Sink&,const core::Clock&,const core::CancellationToken&)noexcept;
}
