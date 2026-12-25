#include <thermion/session/session.hpp>
#include <cstdlib>
#include <iostream>
#include <type_traits>
using namespace thermion;
using namespace session;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
struct Trace {unsigned opens{},reads{},resets{},closes{};bool live{};};
constexpr protocol::Passport expected{11,21,31,41,0x400000,5,protocol::Security::unrestricted};
class Fake final:public protocol::SessionModel{
    Trace& t_;
public:
    explicit Fake(Trace& t):t_(t){}
    protocol::Passport observed=expected;
    bool fail_open{},fail_read{},fail_reset{};
    core::CancellationSource* cancel_read{};
    protocol::Result<void> open(protocol::Selection s)noexcept override{
        CHECK(!t_.live&&s.port==5&&!s.instance.empty()&&s.scan!=0);
        ++t_.opens;t_.live=true;
        if(fail_open)return std::unexpected(protocol::Error::uncertain);
        return {};
    }
    protocol::Result<protocol::Passport> inspect()noexcept override{
        CHECK(t_.live);++t_.reads;
        if(cancel_read)(void)cancel_read->request_cancel();
        if(fail_read)return std::unexpected(protocol::Error::removed);
        return observed;
    }
    protocol::Result<void> enter_boot_model()noexcept override{
        CHECK(t_.live);++t_.resets;
        if(fail_reset)return std::unexpected(protocol::Error::uncertain);
        return {};
    }
    void close()noexcept override{CHECK(t_.live);t_.live=false;++t_.closes;}
    ~Fake()override{CHECK(!t_.live);}
};
class Oracle final:public ModelVerifier{
public:
    bool open_ok=true,boot_ok=true;
    discovery::Tracker* invalidate_on_open_check{};
    bool accept(const OpenEvidence&)const noexcept override{
        if(invalidate_on_open_check)invalidate_on_open_check->invalidate();
        return open_ok;
    }
    bool accept(const BootEvidence&)const noexcept override{return boot_ok;}
};
struct Fixture{
    discovery::Tracker tracker;Trace trace;Oracle oracle;Fake* fake{};
    std::unique_ptr<Broker> broker;
    core::CancellationSource source;
    explicit Fixture():source(make_source()){
        scan(L"USB\\SYNTHETIC\\A");
        auto provider=std::make_unique<Fake>(trace);fake=provider.get();
        auto b=Broker::create(tracker,std::move(provider),oracle);CHECK(b);broker=std::move(*b);
    }
    static core::CancellationSource make_source(){auto s=core::CancellationSource::create();CHECK(s);return std::move(*s);}
    void scan(const wchar_t* id){
        auto g=tracker.begin_scan();CHECK(g);
        const platform::Inventory rows=std::vector<platform::PortRecord>{{id,L"COM5"}};
        CHECK(tracker.finish_scan(*g,rows,source.token()));
    }
    OpenEvidence evidence(std::uint64_t op=1){
        auto c=tracker.candidate(5,tracker.generation());CHECK(c);
        return {*c,expected,Verdict::yes,Verdict::yes,Verdict::yes,Verdict::yes,op,100};
    }
    BootEvidence boot(const OpenEvidence& e,const Broker::Lease& l){
        return {e.candidate,e.expected,e.operation,l.generation(),Verdict::yes,Verdict::yes,Verdict::yes,90};
    }
};
int main(){
    static_assert(!std::is_default_constructible_v<Broker::Lease>);
    static_assert(!std::is_copy_constructible_v<Broker::Lease>);
    unsigned masks=0;
    for(unsigned mask=0;mask<16;++mask){
        Fixture f;auto e=f.evidence();
        Verdict* fields[]={&e.isolation,&e.open_close_profile,&e.exclusive,&e.consent};
        for(unsigned i=0;i<4;++i)if((mask&(1u<<i))==0)*fields[i]=Verdict::no;
        auto l=f.broker->acquire(e,1,f.source.token());CHECK(l.has_value()==(mask==15));++masks;
        CHECK(f.trace.opens==(mask==15?1u:0u)&&f.trace.resets==0);
    }
    for(unsigned mask=0;mask<8;++mask){
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,1,f.source.token());CHECK(l);
        auto b=f.boot(e,*l);Verdict* fields[]={&b.isolation,&b.reset_profile,&b.explicit_consent};
        for(unsigned i=0;i<3;++i)if((mask&(1u<<i))==0)*fields[i]=Verdict::no;
        const auto r=f.broker->enter_boot(*l,b,2,f.source.token());
        CHECK(r.has_value()==(mask==7)&&f.trace.resets==(mask==7?1u:0u));++masks;
        if(r){CHECK(!f.broker->locked()&&f.trace.closes==1);reject(f.broker->enter_boot(*l,b,3,f.source.token()),Error::stale);}
    }
    {
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,1,f.source.token());CHECK(l);
        reject(f.broker->acquire(e,2,f.source.token()),Error::busy);
        Fixture other;auto ol=other.broker->acquire(other.evidence(),1,other.source.token());CHECK(ol);
        reject(f.broker->inspect(*ol,2,f.source.token()),Error::stale);
        reject(f.broker->release(*ol),Error::stale);CHECK(f.broker->locked());
        auto p=f.broker->inspect(*l,2,f.source.token());CHECK(p&&*p==expected);
        auto moved=std::move(*l);reject(f.broker->release(*l),Error::stale);
        CHECK(f.broker->release(moved));reject(f.broker->acquire(e,3,f.source.token()),Error::denied);
        reject(f.broker->acquire(f.evidence(2),3,f.source.token()),Error::stale);
        f.scan(L"USB\\SYNTHETIC\\A");
        auto next=f.broker->acquire(f.evidence(2),3,f.source.token());CHECK(next&&next->generation()!=moved.generation());
        reject(f.broker->inspect(moved,4,f.source.token()),Error::stale);CHECK(f.trace.opens==2);
    }
    for(unsigned k=0;k<7;++k){
        Fixture f;auto e=f.evidence();
        switch(k){
        case 0:f.fake->observed.board++;break;
        case 1:f.fake->observed.device++;break;
        case 2:f.fake->observed.profile++;break;
        case 3:f.fake->observed.provider++;break;
        case 4:f.fake->observed.chip++;break;
        case 5:f.fake->observed.geometry=0x800000;break;
        default:f.fake->observed.security=protocol::Security::unknown;break;
        }
        reject(f.broker->acquire(e,1,f.source.token()),Error::mismatch);
        CHECK(!f.broker->locked()&&f.trace.opens==1&&f.trace.closes==1&&f.trace.resets==0);
    }
    {
        Fixture f;auto e=f.evidence();f.scan(L"USB\\SYNTHETIC\\B");
        reject(f.broker->acquire(e,1,f.source.token()),Error::stale);CHECK(f.trace.opens==0);
        e=f.evidence();auto l=f.broker->acquire(e,2,f.source.token());CHECK(l);
        f.scan(L"USB\\SYNTHETIC\\B");
        reject(f.broker->inspect(*l,3,f.source.token()),Error::stale);CHECK(!f.broker->locked()&&f.trace.closes==1);
    }
    for(auto reason:{Error::expired,Error::cancelled,Error::clock_regression,Error::denied,Error::provider,Error::mismatch}){
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,10,f.source.token());CHECK(l);
        if(reason==Error::cancelled)CHECK(f.source.request_cancel());
        if(reason==Error::denied)f.oracle.open_ok=false;
        if(reason==Error::provider)f.fake->fail_read=true;
        if(reason==Error::mismatch)f.fake->observed.board++;
        reject(f.broker->inspect(*l,reason==Error::expired?100u:reason==Error::clock_regression?9u:11u,f.source.token()),reason);
        CHECK(!f.broker->locked()&&f.trace.closes==1&&f.trace.resets==0);
    }
    {
        Fixture f;auto e=f.evidence();f.fake->fail_open=true;
        reject(f.broker->acquire(e,1,f.source.token()),Error::provider);
        CHECK(f.trace.closes==1&&!f.broker->locked());
        reject(f.broker->acquire(e,2,f.source.token()),Error::denied);
    }
    {
        Fixture f;auto e=f.evidence();f.fake->cancel_read=&f.source;
        reject(f.broker->acquire(e,1,f.source.token()),Error::cancelled);
        CHECK(f.trace.closes==1&&f.trace.resets==0);
    }
    {
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,1,f.source.token());CHECK(l);
        auto b=f.boot(e,*l);b.generation++;reject(f.broker->enter_boot(*l,b,2,f.source.token()),Error::denied);
        b=f.boot(e,*l);f.oracle.boot_ok=false;reject(f.broker->enter_boot(*l,b,2,f.source.token()),Error::denied);
        f.oracle.boot_ok=true;b.expires=2;reject(f.broker->enter_boot(*l,b,2,f.source.token()),Error::expired);
        b=f.boot(e,*l);f.fake->fail_reset=true;reject(f.broker->enter_boot(*l,b,3,f.source.token()),Error::provider);
        CHECK(f.trace.resets==1&&f.trace.closes==1&&!f.broker->locked());
        reject(f.broker->enter_boot(*l,b,4,f.source.token()),Error::stale);
    }
    {
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,1,f.source.token());CHECK(l);
        auto alternate=core::CancellationSource::create();CHECK(alternate);
        CHECK(f.source.request_cancel());
        reject(f.broker->inspect(*l,2,alternate->token()),Error::cancelled);
        CHECK(f.trace.closes==1&&!f.broker->locked());
    }
    {
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,1,f.source.token());CHECK(l);
        auto b=f.boot(e,*l);CHECK(f.broker->enter_boot(*l,b,2,f.source.token()));
        reject(f.broker->acquire(f.evidence(2),3,f.source.token()),Error::stale);
        f.scan(L"USB\\SYNTHETIC\\A");auto n=f.broker->acquire(f.evidence(2),3,f.source.token());CHECK(n);
        reject(f.broker->enter_boot(*n,b,4,f.source.token()),Error::denied);CHECK(f.trace.resets==1);
    }
    {
        Fixture f;auto e=f.evidence();e.open_close_profile=Verdict::unknown;
        reject(f.broker->acquire(e,1,f.source.token()),Error::denied);CHECK(f.trace.opens==0);
        e=f.evidence();e.expected.security=protocol::Security::restricted;
        reject(f.broker->acquire(e,1,f.source.token()),Error::denied);CHECK(f.trace.opens==0);
    }
    {
        Fixture f;auto e=f.evidence();auto l=f.broker->acquire(e,1,f.source.token());CHECK(l);
        const auto reads=f.trace.reads;f.oracle.invalidate_on_open_check=&f.tracker;
        reject(f.broker->inspect(*l,2,f.source.token()),Error::stale);
        CHECK(f.trace.reads==reads&&f.trace.closes==1&&!f.broker->locked());
    }
    std::cout<<"P03_03_SESSION_PASS masks="<<masks<<" identity_negatives=7 native_not_called=1\n";
}
