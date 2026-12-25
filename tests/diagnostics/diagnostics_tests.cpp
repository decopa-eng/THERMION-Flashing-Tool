#include <thermion/diagnostics/usb_diagnostics.hpp>
#include <thermion/session/session.hpp>
#include <thermion/transport/transport.hpp>
#include <cstdlib>
#include <iostream>
namespace d=thermion::diagnostics;
namespace c=thermion::core;
namespace s=thermion::session;
namespace p=thermion::protocol;
namespace tr=thermion::transport;
namespace discovery=thermion::discovery;
namespace platform=thermion::platform;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
void expect(d::Observation o,d::Finding f,std::uint64_t scan=1,std::uint64_t gen=0){
    const auto r=d::diagnose(o,scan,gen);CHECK(r.finding==f&&!r.physical_ready);
    CHECK(r.retain_pending_io==(o.transfer==d::Transfer::draining||static_cast<unsigned>(o.transfer)>7));
    if(r.retain_pending_io)CHECK(r.advice==d::Advice::retain_resources);
}
constexpr d::Observation passive{1,0,d::Inventory::unique,d::Driver::unknown,d::Access::not_attempted,d::Transfer::not_attempted,d::Identity::not_inspected};
void cases(){
    using enum d::Finding;
    auto o=passive;expect(o,passive_candidate);
    o.inventory=d::Inventory::absent;expect(o,absent);
    o.inventory=d::Inventory::ambiguous;expect(o,ambiguous);
    o.inventory=d::Inventory::incomplete;expect(o,incomplete);
    o.inventory=d::Inventory::unknown;expect(o,unknown);
    o=passive;o.driver=d::Driver::missing;expect(o,driver_missing);
    o.driver=d::Driver::problem;expect(o,driver_problem);
    o=passive;o.access=d::Access::locked;expect(o,locked);
    o.access=d::Access::denied;expect(o,access_denied);
    o.access=d::Access::failed;expect(o,access_failed);
    o.access=d::Access::unknown;expect(o,unknown);
    o=passive;expect(o,stale,2);expect(o,stale,1,1);
    o.driver=static_cast<d::Driver>(255);expect(o,inconsistent);
    o=passive;o.access=d::Access::exclusive;expect(o,inconsistent);
    o.generation=1;o.driver=d::Driver::ready;
    o.transfer=d::Transfer::timeout;expect(o,timeout,1,1);
    o.transfer=d::Transfer::cancelled;expect(o,cancelled,1,1);
    o.transfer=d::Transfer::removed;expect(o,removed,1,1);
    o.transfer=d::Transfer::failed;expect(o,io_failed,1,1);
    o.transfer=d::Transfer::draining;expect(o,draining,1,1);
    o.transfer=d::Transfer::success;o.identity=d::Identity::mismatch;expect(o,identity_mismatch,1,1);
    o.identity=d::Identity::match;expect(o,inspected_model,1,1);
    o.driver=d::Driver::unknown;expect(o,unknown,1,1);
    o.inventory=d::Inventory::absent;expect(o,inconsistent,1,1);
    o.inventory=d::Inventory::unique;o.access=d::Access::locked;expect(o,inconsistent,1,1);
    o=passive;o.inventory=d::Inventory::absent;o.access=d::Access::locked;expect(o,inconsistent);
    o=passive;o.access=d::Access::failed;o.driver=d::Driver::missing;expect(o,inconsistent);
    o=passive;o.transfer=d::Transfer::draining;expect(o,inconsistent);expect(o,stale,2);
    o.transfer=static_cast<d::Transfer>(255);expect(o,inconsistent);
    o=passive;o.generation=1;expect(o,inconsistent,1,1);
}
struct Trace{unsigned opens{},reads{},resets{},closes{},starts{},cancels{};};
constexpr p::Passport passport{11,21,31,41,0x400000,5,p::Security::unrestricted};
class Provider final:public p::SessionModel{
    Trace& t;
public:
    explicit Provider(Trace& x):t(x){}
    p::Result<void> open(p::Selection)noexcept override{++t.opens;return {};}
    p::Result<p::Passport> inspect()noexcept override{++t.reads;return passport;}
    p::Result<void> enter_boot_model()noexcept override{++t.resets;return {};}
    void close()noexcept override{++t.closes;}
};
class Oracle final:public s::ModelVerifier{
public:bool accept(const s::OpenEvidence&)const noexcept override{return true;}
    bool accept(const s::BootEvidence&)const noexcept override{return false;}
};
class Backend final:public tr::Backend{
    Trace& t;
public:
    explicit Backend(Trace& x):t(x){}
    tr::Completion start(tr::Direction,std::span<std::byte>)noexcept override{++t.starts;return {tr::CompletionKind::pending};}
    tr::Completion poll()noexcept override{return {tr::CompletionKind::pending};}
    void cancel()noexcept override{++t.cancels;}
    tr::Completion wait_terminal()noexcept override{return {tr::CompletionKind::aborted};}
};
void integration(){
    Trace trace;Oracle oracle;discovery::Tracker tracker;
    auto source=c::CancellationSource::create();CHECK(source);const auto token=source->token();
    const auto broker=s::Broker::create(tracker,std::make_unique<Provider>(trace),oracle);CHECK(broker);
    const auto transport=tr::Transport::create(std::make_unique<Backend>(trace));CHECK(transport);
    auto scan=tracker.begin_scan();CHECK(scan);
    const platform::Inventory empty=std::vector<platform::PortRecord>{};
    CHECK(tracker.finish_scan(*scan,empty,token));
    d::Observation o=passive;o.scan=*scan;o.inventory=d::Inventory::absent;expect(o,d::Finding::absent,*scan);
    CHECK(trace.opens==0&&trace.starts==0&&trace.resets==0);
    scan=tracker.begin_scan();CHECK(scan);
    const platform::Inventory rows=std::vector<platform::PortRecord>{{L"USB\\SYNTHETIC\\A",L"COM5"}};
    CHECK(tracker.finish_scan(*scan,rows,token));
    auto candidate=tracker.candidate(5,*scan);CHECK(candidate);
    o=passive;o.scan=*scan;expect(o,d::Finding::passive_candidate,*scan);
    CHECK(trace.opens==0&&trace.starts==0&&trace.resets==0);
    s::OpenEvidence e{*candidate,passport,s::Verdict::yes,s::Verdict::yes,s::Verdict::yes,s::Verdict::yes,1,100};
    auto lease=(*broker)->acquire(e,1,token);CHECK(lease&&trace.opens==1);
    const auto gen=lease->generation();o.generation=gen;o.access=d::Access::exclusive;
    o.driver=d::Driver::ready;o.identity=d::Identity::match;
    const auto duplicate=(*broker)->acquire(e,2,token);CHECK(!duplicate&&duplicate.error()==s::Error::busy);
    // Busy broker is not evidence of another OS process locking the port.
    CHECK(trace.opens==1);expect(o,d::Finding::unknown,*scan,gen);
    CHECK((*transport)->read(1,2,3,token));(*transport)->poll(5);
    CHECK((*transport)->state()==tr::State::draining&&trace.cancels==1);
    o.transfer=d::Transfer::draining;expect(o,d::Finding::draining,*scan,gen);
    (*transport)->shutdown();CHECK((*transport)->state()==tr::State::draining);
    tracker.invalidate();expect(o,d::Finding::stale,tracker.generation(),gen);
    CHECK(!(*broker)->inspect(*lease,6,token)&&trace.closes==1&&!(*broker)->locked());
    CHECK(trace.opens==1&&trace.starts==1&&trace.resets==0);
}
int main(){
    cases();integration();unsigned count=0;
    for(unsigned inv=0;inv<5;++inv)for(unsigned drv=0;drv<4;++drv)
      for(unsigned acc=0;acc<6;++acc)for(unsigned io=0;io<8;++io)for(unsigned id=0;id<4;++id)
        for(unsigned gen=0;gen<2;++gen){
        const d::Observation o{1,gen,static_cast<d::Inventory>(inv),static_cast<d::Driver>(drv),
          static_cast<d::Access>(acc),static_cast<d::Transfer>(io),static_cast<d::Identity>(id)};
        const auto r=d::diagnose(o,1,gen);CHECK(!r.physical_ready);
        CHECK(r.retain_pending_io==(io==7));
        const auto old=d::diagnose(o,2,gen);
        CHECK(old.finding==d::Finding::stale&&old.retain_pending_io==(io==7));
        if(io==7)CHECK(old.advice==d::Advice::retain_resources&&r.advice==d::Advice::retain_resources);
        if(r.finding==d::Finding::inspected_model)CHECK(inv==2&&drv==1&&acc==2&&io==2&&id==2&&gen==1);
        if(r.finding==d::Finding::driver_missing)CHECK(drv==2);
        if(r.finding==d::Finding::locked)CHECK(acc==3);
        ++count;
      }
    std::cout<<"P03_04_DIAGNOSTICS_PASS combinations="<<count<<" no_auto_open_reset=1\n";
}
