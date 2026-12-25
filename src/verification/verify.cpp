#include <thermion/verification/verify.hpp>
#include <algorithm>
#include <array>
namespace thermion::verification {
namespace {
bool nonzero(const Digest& d)noexcept{return std::any_of(d.begin(),d.end(),[](std::byte x){return x!=std::byte{};});}
bool valid(const Binding& b)noexcept{
    return b.device&&b.generation&&b.operation&&b.reader&&b.capacity==geometry&&b.expires&&
        nonzero(b.plan)&&nonzero(b.before)&&nonzero(b.after)&&
        (b.history==History::unknown||b.history==History::no_mutation||b.history==History::reconciled);
}
}
Report verify(Binding b,const core::OwnedBytes& before,const core::OwnedBytes& expected,
    ReadModel& source,const EvidenceModel& evidence,const core::Clock& clock,const core::CancellationToken& token)noexcept{
    Report r{};
    const auto stop=[&](Reason reason)noexcept{r.reason=reason;return r;};
    const auto old=before.view(),after=expected.view();
    if(!valid(b)||old.size()!=geometry||after.size()!=geometry)return stop(Reason::invalid);
    core::ClockCursor cursor(0);
    const auto ready=[&]()noexcept{
        if(token.cancelled())return Reason::cancelled;
        const auto now=cursor.sample(clock);if(!now)return Reason::clock;
        if(*now>=b.expires)return Reason::expired;
        if(!source.qualified(b)||!evidence.accept(b)||!source.qualified(b))return Reason::unqualified;
        if(token.cancelled())return Reason::cancelled;
        const auto end=cursor.sample(clock);if(!end)return Reason::clock;
        return *end>=b.expires?Reason::expired:Reason::none;
    };
    if(const auto reason=ready();reason!=Reason::none)return stop(reason);
    const auto old_hash=platform::sha256(old,token),after_hash=platform::sha256(after,token);
    if(token.cancelled())return stop(Reason::cancelled);
    if(!old_hash||!after_hash||*old_hash!=b.before||*after_hash!=b.after)return stop(Reason::invalid);
    const bool same=std::equal(old.begin(),old.end(),after.begin());
    if(b.history==History::no_mutation&&!same)return stop(Reason::invalid);
    std::array<std::byte,chunk> scratch{};
    for(std::uint32_t offset=0;offset<geometry;offset+=chunk){
        if(const auto reason=ready();reason!=Reason::none)return stop(reason);
        // Poison every byte with its expected complement. A false success
        // leaving any output byte untouched cannot yield a full match.
        // This does not establish that a dishonest adapter read the device.
        for(std::uint32_t n=0;n<chunk;++n)scratch[n]=~after[offset+n];
        const auto got=source.read(b,offset,scratch);
        if(const auto reason=ready();reason!=Reason::none)return stop(reason);
        if(!got)return stop(Reason::io);
        if(*got!=scratch.size())return stop(Reason::short_read);
        bool sector_bad=false;
        for(std::uint32_t n=0;n<chunk;++n){
            const auto pos=offset+n;
            if(scratch[n]!=after[pos]){
                if(r.first_mismatch==no_offset)r.first_mismatch=pos;
                if(old[pos]!=after[pos])++r.changed_mismatches;else ++r.retained_mismatches;
                sector_bad=true;
            }
            if((n+1)%sector==0){if(sector_bad)++r.mismatched_sectors;sector_bad=false;}
        }
        r.compared+=chunk;
    }
    // Keep the final result tied to both immutable source images, even if
    // an accidental adapter-side modification occurred outside its contract.
    const auto end_before=platform::sha256(old,token),end_after=platform::sha256(after,token);
    if(token.cancelled())return stop(Reason::cancelled);
    if(!end_before||!end_after||*end_before!=b.before||*end_after!=b.after)return stop(Reason::invalid);
    if(const auto reason=ready();reason!=Reason::none)return stop(reason);
    if(r.changed_mismatches||r.retained_mismatches){r.status=Status::mismatch;return r;}
    // Every byte matched the immutable expected image whose digest was checked.
    // This is not a separately streamed digest of the source or physical proof.
    r.full_match=true;r.matched_digest=b.after;
    if(b.history==History::unknown)return stop(Reason::unknown_history);
    r.status=b.history==History::no_mutation?Status::no_write:Status::exact;
    return r;
}
}
