#include "executor.hpp"
#include <algorithm>
#include <optional>
namespace thermion::executor {
namespace {
constexpr std::uint32_t geometry=planner::geometry,sector=4096,page=256;
using core::OwnedBytes;
struct Images {OwnedBytes before,after;PlanIdentity id;};
core::Result<Images> render(const planner::Plan& plan,const core::CancellationToken& token)noexcept{
    if(!plan.valid()||plan.blocks().empty())return std::unexpected(core::Error::invalid_argument);
    try{
        std::vector<std::byte> old(geometry),after(geometry);
        for(std::uint32_t off=0;off<geometry;off+=65536){
            if(token.cancelled())return std::unexpected(core::Error::cancelled);
            if(!plan.before(off,std::span(old).subspan(off,65536))||
               !plan.expected_after(off,std::span(after).subspan(off,65536)))return std::unexpected(core::Error::invalid_argument);
        }
        std::array<bool,geometry/sector> covered{};
        // Canonical ordered footprint plus both full image digests.
        std::vector<std::byte> encoded(64);
        for(const auto& b:plan.blocks()){
            if(b.bytes!=sector||b.offset%sector||!core::ByteRange::make(b.offset,b.bytes,geometry)||
               covered[b.offset/sector])return std::unexpected(core::Error::invalid_argument);
            covered[b.offset/sector]=true;
            for(unsigned shift=0;shift<32;shift+=8)encoded.push_back(static_cast<std::byte>((b.offset>>shift)&255u));
        }
        for(std::uint32_t off=0;off<geometry;off+=sector){
            const bool changed=!std::equal(old.begin()+off,old.begin()+off+sector,after.begin()+off);
            if(changed!=covered[off/sector])return std::unexpected(core::Error::invalid_argument);
        }
        const auto a=platform::sha256(old,token),b=platform::sha256(after,token);
        if(!a||!b)return std::unexpected(core::Error::cancelled);
        std::copy(a->begin(),a->end(),encoded.begin());std::copy(b->begin(),b->end(),encoded.begin()+32);
        const auto d=platform::sha256(encoded,token);if(!d)return std::unexpected(d.error());
        auto o=OwnedBytes::copy_of(old,geometry),n=OwnedBytes::copy_of(after,geometry);
        if(!o||!n)return std::unexpected(core::Error::allocation_failed);
        return Images{std::move(*o),std::move(*n),{*a,*b,*d}};
    }catch(const std::bad_alloc&){return std::unexpected(core::Error::allocation_failed);}
    catch(const std::length_error&){return std::unexpected(core::Error::limit_exceeded);}
}
}
core::Result<PlanIdentity> identify(const planner::Plan& p,const core::CancellationToken& t)noexcept{
    auto x=render(p,t);if(!x)return std::unexpected(x.error());return x->id;
}
Report execute(const planner::Plan& plan,policy::Binding b,policy::ModelPolicy& policy,journal::Writer& log,
    Device& dev,Evidence& ev,verification::Binding vb,verification::ReadModel& reader,const verification::EvidenceModel& ve,
    const core::Clock& clock,const core::CancellationToken& token)noexcept{
    Report out{};
    const auto fail=[&]()noexcept{log.retire();policy.revoke();if(out.commands||policy.state()==policy::State::RECOVERY_REQUIRED)out.outcome=Outcome::recovery_required;return out;};
    if(policy.state()!=policy::State::BACKUP||!policy.bound_to(b))return out;
    if(b.geometry!=geometry||b.steps!=plan.blocks().size()||
       !log.initial({b.device,b.generation,b.operation,b.steps,b.plan,b.backup},b.journal))return fail();
    auto images=render(plan,token);
    if(!images||images->id.before!=b.before||images->id.plan!=b.plan||
       vb.device!=b.device||vb.generation!=b.generation||vb.operation!=b.operation||vb.capacity!=geometry||
       vb.plan!=b.plan||vb.before!=b.before||vb.after!=images->id.after||vb.reader==0||vb.reader==b.provider||vb.expires==0||
       vb.history!=verification::History::reconciled||!reader.qualified(vb)||!ev.admit(b,images->id))return fail();
    core::ClockCursor cursor(0);
    const auto now=[&]()->core::Result<core::Tick>{
        if(token.cancelled()||!dev.live(b))return std::unexpected(core::Error::cancelled);
        const auto t=cursor.sample(clock);
        if(!t||*t>=b.qualification.expires||*t>=vb.expires||token.cancelled())return std::unexpected(core::Error::cancelled);
        return t;
    };
    const auto old=images->before.view(),after=images->after.view();
    Sector scratch{},erased{};erased.fill(std::byte{255});
    const auto equal_read=[&](std::uint32_t off,std::span<const std::byte> expected){
        if(!now())return false;
        auto dest=std::span(scratch).first(expected.size());
        for(std::size_t k=0;k<expected.size();++k)dest[k]=~expected[k];
        const auto n=dev.read(b,off,dest);
        return now().has_value()&&n&&*n==dest.size()&&std::equal(dest.begin(),dest.end(),expected.begin());
    };
    // Recheck all before bytes before the first mutation, not just the first sector.
    for(std::uint32_t off=0;off<geometry;off+=sector)if(!equal_read(off,old.subspan(off,sector)))return fail();
    std::optional<policy::ModelPolicy::Permit> permit;
    for(std::uint32_t step=0;step<b.steps;++step){
        const auto block=plan.blocks()[step];const auto off=block.offset;
        const auto prior=old.subspan(off,sector),desired=after.subspan(off,sector);
        const auto hash=platform::sha256(desired,token);
        if(!hash||!equal_read(off,prior))return fail();
        const journal::Step intent{step,off,sector,*hash};
        if(!log.intent(intent))return fail();
        auto rs=ev.receipts(b,step,log.head());auto tick=now();if(!tick)return fail();
        if(step==0){
            auto p=policy.arm(rs,*tick,token);if(!p)return fail();permit.emplace(std::move(*p));
            tick=now();if(!tick||!policy.execute(*permit,rs,*tick,token))return fail();
        }
        tick=now();if(!tick||!policy.dispatch(*permit,rs,step,*tick,token))return fail();
        const auto command=[&](auto invoke,std::span<const std::byte> untouched){
            for(unsigned attempt=0;attempt<2;++attempt){
                if(!log.check_pending(intent))return false;
                const auto fresh=ev.receipts(b,step,log.head());const auto t=now();
                if(!t)return false;
                const auto until=policy.checkpoint(*permit,fresh,step,*t,token);
                const auto final_tick=now();
                if(!until||!final_tick||*final_tick>=*until||token.cancelled())return false;
                ++out.commands;const auto result=invoke();
                if(!now())return false;
                if(result==Command::acknowledged)return true;
                if(result!=Command::proven_no_effect||attempt!=0||!equal_read(off,untouched))return false;
                ++out.retries;
            }
            return false;
        };
        if(!equal_read(off,prior)||!command([&]{return dev.erase_sector(b,off);},prior)||!equal_read(off,erased))return fail();
        Sector intermediate=erased;
        for(std::uint32_t pos=0;pos<sector;pos+=page){
            const auto data=std::span<const std::byte,256>(desired.subspan(pos,page));
            const auto empty=std::span<const std::byte>(erased).first(page);
            if(std::equal(data.begin(),data.end(),empty.begin()))continue;
            if(!equal_read(off+pos,empty)||!command([&]{return dev.program_page(b,off+pos,data);},intermediate)||
               !equal_read(off+pos,data))return fail();
            std::copy(data.begin(),data.end(),intermediate.begin()+pos);
        }
        if(!equal_read(off,desired)||!log.check_pending(intent)||!log.verified(*hash))return fail();
        auto guard=ev.guard(b,policy.state(),policy::Event::writes_finished,step);
        tick=now();if(!tick||!policy.reconcile(guard,step,*tick,token))return fail();
        ++out.steps;
    }
    auto guard=ev.guard(b,policy.state(),policy::Event::writes_finished,policy::no_step);
    auto tick=now();if(!tick||!policy.advance(policy::Event::writes_finished,guard,*tick,token))return fail();
    const auto full=verification::verify(vb,images->before,images->after,reader,ve,clock,token);
    if(full.status!=verification::Status::exact||!full.full_match||full.compared!=geometry||
       full.matched_digest!=images->id.after||!log.complete())return fail();
    guard=ev.guard(b,policy.state(),policy::Event::full_match,policy::no_step);
    tick=now();if(!tick||!policy.advance(policy::Event::full_match,guard,*tick,token))return fail();
    out.outcome=Outcome::verified;return out;
}
}
