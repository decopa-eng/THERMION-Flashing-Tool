#include <thermion/reporting/report.hpp>
#include <algorithm>
namespace thermion::reporting {
namespace {
bool valid(const Observation& o)noexcept{
    return static_cast<unsigned>(o.storage)<=static_cast<unsigned>(Storage::no_write_verified)&&
        static_cast<unsigned>(o.boot)<=static_cast<unsigned>(Boot::observed)&&o.planned_steps<=journal::max_steps&&
        (o.storage!=Storage::no_write_verified||o.planned_steps==0)&&
        (o.storage!=Storage::flash_verified||o.planned_steps!=0)&&
        (o.boot!=Boot::observed||o.storage==Storage::flash_verified||o.storage==Storage::no_write_verified);
}
bool safe(Sink& s)noexcept{const auto f=s.facts();return f.local&&f.restricted&&f.no_reparse&&f.exclusive&&f.durable;}
constexpr std::array<const char*,5> storage_names{"unknown","blocked","interrupted","flash_verified","no_write_verified"};
constexpr std::array<const char*,3> boot_names{"not_tested","unknown","observed"};
constexpr std::array<const char*,4> journal_names{"not_supplied","unreadable","incomplete","complete"};
struct Cleanup{Sink& sink;~Cleanup(){sink.abandon_staging();}};
}
Result<Snapshot> project(Identity identity,Observation o,const JournalSource* src,const Witness& witness,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!identity.device||!identity.generation||!identity.operation||!valid(o))return std::unexpected(Error::invalid);
    JournalState j=JournalState::not_supplied;std::uint32_t steps=0;bool pending=false;
    if(src){
        if(src->binding.device!=identity.device||src->binding.generation!=identity.generation||src->binding.operation!=identity.operation||src->binding.steps!=o.planned_steps||o.planned_steps==0)return std::unexpected(Error::invalid);
        const auto r=journal::inspect(src->binding,src->store,token);
        if(token.cancelled())return std::unexpected(Error::cancelled);
        if(!r)j=JournalState::unreadable;
        else{j=r->last==journal::Phase::complete?JournalState::complete:JournalState::incomplete;steps=r->verified_steps;pending=r->pending_intent;}
    }
    // The witness must independently bind actual operation outcome to this
    // projection in composition. No identity or other private field exported.
    const bool accepted=witness.accept(identity,o,src?&src->binding:nullptr);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!accepted||(o.storage==Storage::flash_verified&&j!=JournalState::complete)||
       (o.storage==Storage::no_write_verified&&src)||(o.storage==Storage::blocked&&(steps||pending||j==JournalState::unreadable))){
        o.storage=Storage::unknown;o.boot=Boot::unknown;
    }
    return Snapshot(o.storage,o.boot,j,o.planned_steps,steps,pending);
}
Result<std::uint64_t> History::append(const Snapshot& report)noexcept{
    if(used_==entries_.size()||next_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Error::full);
    const auto n=next_++;entries_[used_++].emplace(Entry{n,report});return n;
}
Result<Entry> History::at(std::size_t n)const noexcept{
    if(n>=used_)return std::unexpected(Error::missing);
    return *entries_[n];
}
Result<void> History::discard_oldest(std::size_t n,bool approved)noexcept{
    if(!approved)return std::unexpected(Error::denied);
    if(n==0||n>used_)return std::unexpected(Error::invalid);
    for(std::size_t i=n;i<used_;++i)entries_[i-n]=entries_[i];
    for(std::size_t i=used_-n;i<used_;++i)entries_[i].reset();
    used_-=n;return {};
}
Result<std::string> serialize(const Entry& e)noexcept{
    if(!e.sequence())return std::unexpected(Error::invalid);
    const auto& s=e.report();
    try{
        std::string out="{\"schema\":1,\"scope\":\"host_model\",\"sequence\":";
        out+=std::to_string(e.sequence());out+=",\"storage\":\"";out+=storage_names[static_cast<unsigned>(s.storage())];
        out+="\",\"boot\":\"";out+=boot_names[static_cast<unsigned>(s.boot())];
        out+="\",\"journal\":\"";out+=journal_names[static_cast<unsigned>(s.journal_state())];
        out+="\",\"planned_steps\":";out+=std::to_string(s.planned_steps());
        out+=",\"verified_steps\":";out+=std::to_string(s.verified_steps());
        out+=",\"pending_intent\":";out+=s.pending_intent()?"true":"false";
        out+=",\"physical_acceptance\":false}\n";
        if(out.size()>export_cap)return std::unexpected(Error::invalid);
        return out;
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::allocation);}
}
Result<void> export_local(const Entry& e,const Approval& a,const ExportWitness& witness,Sink& s,const core::Clock& clock,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    const auto text=serialize(e);if(!text)return std::unexpected(text.error());
    const auto bytes=std::as_bytes(std::span<const char>(text->data(),text->size()));
    const auto digest=platform::sha256(bytes,token);
    if(!digest||a.sequence!=e.sequence()||a.digest!=*digest||!a.expires)return std::unexpected(token.cancelled()?Error::cancelled:Error::denied);
    core::ClockCursor cursor(0);
    const auto ready=[&]()noexcept{
        if(token.cancelled()||!safe(s))return false;
        const auto now=cursor.sample(clock);if(!now||*now>=a.expires||!witness.accept(a)||!safe(s))return false;
        const auto end=cursor.sample(clock);return end&&*end<a.expires&&!token.cancelled();
    };
    if(!ready())return std::unexpected(Error::denied);
    const auto started=s.begin(e.sequence(),bytes.size());if(!started)return std::unexpected(started.error());
    Cleanup cleanup{s};
    if(!ready())return std::unexpected(Error::denied);
    const auto n=s.append(bytes);if(!n||*n!=bytes.size())return std::unexpected(Error::io);
    if(!ready()||!s.seal())return std::unexpected(Error::io);
    std::array<std::byte,export_cap> buf{};auto out=std::span(buf).first(bytes.size());
    for(std::size_t i=0;i<out.size();++i)out[i]=~bytes[i];
    if(!ready())return std::unexpected(Error::denied);
    const auto stage=s.staged_size();
    if(!stage||*stage!=bytes.size()||!ready())return std::unexpected(Error::io);
    const auto read=s.read_staged(out);
    if(!stage||*stage!=bytes.size()||!read||*read!=bytes.size()||!std::equal(out.begin(),out.end(),bytes.begin()))return std::unexpected(Error::io);
    const auto end_stage=s.staged_size();
    if(!end_stage||*end_stage!=bytes.size()||!ready())return std::unexpected(Error::denied);
    if(!s.publish_new())return std::unexpected(Error::uncertain);
    if(!ready())return std::unexpected(Error::uncertain);
    // Poison every byte so an ACK without delivery cannot pass.
    for(std::size_t i=0;i<out.size();++i)out[i]=~bytes[i];
    const auto size=s.committed_size(e.sequence());
    if(!size||*size!=bytes.size()||!ready())return std::unexpected(Error::uncertain);
    const auto got=s.read_committed(e.sequence(),out);
    const auto final=s.committed_size(e.sequence());
    if(!size||*size!=bytes.size()||!got||*got!=bytes.size()||!final||*final!=bytes.size()||
       !std::equal(out.begin(),out.end(),bytes.begin())||!ready())return std::unexpected(Error::uncertain);
    return {};
}
}
