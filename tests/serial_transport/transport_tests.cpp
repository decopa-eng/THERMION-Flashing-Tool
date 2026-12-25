#include <thermion/transport/transport.hpp>
#include "native_port.hpp"
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <type_traits>
using namespace thermion;
using namespace transport;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const Result<T>& x,Error e){CHECK(!x&&x.error()==e);}
struct Trace{unsigned starts{},polls{},cancels{},waits{},destructs{};bool live{};std::byte captured{};};
class Fake final:public Backend{
    Trace& t_;
    std::span<std::byte> b_{};
    Direction d_{};
public:
    explicit Fake(Trace& t):t_(t){}
    ~Fake()override{CHECK(!t_.live);++t_.destructs;}
    Completion initial{CompletionKind::pending},next{CompletionKind::pending};
    core::CancellationSource* cancel_during_completion{};
    Completion start(Direction d,std::span<std::byte> b)noexcept override{
        CHECK(!t_.live);++t_.starts;t_.live=true;b_=b;d_=d;
        return result(initial);
    }
    Completion result(Completion r)noexcept{
        if(r.kind!=CompletionKind::pending){
            CHECK(t_.live);t_.captured=b_[0];
            if(d_==Direction::read&&r.kind==CompletionKind::success)
                std::fill_n(b_.begin(),std::min(r.bytes,b_.size()),std::byte{0x42});
            b_={};t_.live=false;
            if(cancel_during_completion)(void)cancel_during_completion->request_cancel();
        }
        return r;
    }
    Completion poll()noexcept override{++t_.polls;return result(next);}
    void cancel()noexcept override{CHECK(t_.live);++t_.cancels;}
    Completion wait_terminal()noexcept override{++t_.waits;return result({CompletionKind::aborted});}
};
struct Fixture{
    Trace trace;Fake* fake;std::unique_ptr<Transport> port;
    Fixture(){auto b=std::make_unique<Fake>(trace);fake=b.get();auto t=Transport::create(std::move(b));CHECK(t);port=std::move(*t);}
};
int main(){
    static_assert(!std::is_default_constructible_v<detail::NativeAdmission>);
    static_assert(!std::is_copy_constructible_v<detail::NativeAdmission>);
    auto source=core::CancellationSource::create();CHECK(source);const auto c=source->token();
    {
        Fixture f;std::array out{std::byte{0},std::byte{0},std::byte{0}};
        reject(f.port->read(0,0,5,c),Error::invalid);reject(f.port->read(buffer_limit+1,0,5,c),Error::invalid);
        reject(f.port->read(1,0,0,c),Error::invalid);
        CHECK(f.port->read(3,1,5,c));reject(f.port->read(1,1,5,c),Error::busy);
        reject(f.port->take(out),Error::busy);f.port->poll(2);CHECK(f.trace.live);
        f.fake->next={CompletionKind::success,2};f.port->poll(3);
        reject(f.port->take(std::span(out).first(1)),Error::invalid);
        const auto got=f.port->take(out);CHECK(got&&got->bytes==2&&got->short_read&&out[0]==std::byte{0x42}&&out[2]==std::byte{0});
        f.fake->initial={CompletionKind::success,0};CHECK(f.port->read(1,3,5,c));const auto empty=f.port->take(out);CHECK(empty&&empty->short_read&&empty->bytes==0);
        reject(f.port->line_control(),Error::line_control_denied);CHECK(f.trace.starts==2);
    }
    {
        Fixture f;std::array bytes{std::byte{0x31},std::byte{0x32}};
        CHECK(f.port->write(bytes,0,10,c));bytes[0]=std::byte{0};
        f.fake->next={CompletionKind::success,2};f.port->poll(1);
        const auto written=f.port->take();CHECK(f.trace.captured==std::byte{0x31}&&written&&written->bytes==2);
        CHECK(f.port->write(bytes,2,10,c));f.fake->next={CompletionKind::success,1};f.port->poll(3);
        reject(f.port->take(),Error::short_write);CHECK(f.trace.destructs==1&&f.port->state()==State::closed);
    }
    unsigned cases=0;
    for(auto reason:{Error::timeout,Error::cancelled,Error::clock_regression})
      for(auto terminal:{CompletionKind::success,CompletionKind::aborted,CompletionKind::removed,CompletionKind::failed}){
        Fixture f;auto local=core::CancellationSource::create();CHECK(local);const auto token=local->token();
        CHECK(f.port->read(8,10,5,token));
        if(reason==Error::cancelled)CHECK(local->request_cancel());
        const auto now=reason==Error::timeout?15u:reason==Error::clock_regression?9u:11u;
        f.port->poll(now);CHECK(f.port->state()==State::draining&&f.trace.live&&f.trace.cancels==1);
        reject(f.port->read(1,now,1,token),Error::busy);reject(f.port->take(),Error::busy);
        f.port->poll(now);CHECK(f.trace.live&&f.trace.cancels==1);
        f.fake->next={terminal,terminal==CompletionKind::success?8u:0u};f.port->poll(now);
        CHECK(!f.trace.live&&f.trace.destructs==1);std::array out{std::byte{0x99}};
        reject(f.port->take(out),reason);CHECK(out[0]==std::byte{0x99}&&f.port->state()==State::closed);++cases;
      }
    for(auto terminal:{CompletionKind::removed,CompletionKind::failed,CompletionKind::aborted}){
        Fixture f;CHECK(f.port->read(1,1,3,c));f.fake->next={terminal};f.port->poll(2);
        reject(f.port->take(),terminal==CompletionKind::removed?Error::removed:terminal==CompletionKind::aborted?Error::cancelled:Error::io_failure);
    }
    {
        Fixture f;CHECK(f.port->read(1,1,3,c));f.fake->next={CompletionKind::success,2};f.port->poll(2);reject(f.port->take(),Error::invalid_completion);
    }
    {
        Fixture f;CHECK(f.port->read(1,1,3,c));f.port->shutdown();f.port->shutdown();
        CHECK(f.port->state()==State::draining&&f.trace.live&&f.trace.cancels==1);
        f.port.reset();CHECK(f.trace.waits==1&&f.trace.destructs==1&&!f.trace.live);
    }
    {
        Fixture f;CHECK(f.port->read(1,1,3,c));f.port->shutdown();f.fake->next={CompletionKind::aborted};
        f.port->poll(2);CHECK(f.port->state()==State::closed&&f.trace.destructs==1);
    }
    for(bool immediate:{false,true}){
        Fixture f;auto local=core::CancellationSource::create();CHECK(local);
        f.fake->cancel_during_completion=&*local;
        if(immediate)f.fake->initial={CompletionKind::success,1};
        CHECK(f.port->read(1,1,5,local->token()));
        if(!immediate){f.fake->next={CompletionKind::success,1};f.port->poll(2);}
        std::array out{std::byte{0x99}};reject(f.port->take(out),Error::cancelled);
        CHECK(out[0]==std::byte{0x99}&&f.trace.cancels==0&&f.trace.destructs==1&&!f.trace.live);
    }
    {
        Fixture f;auto local=core::CancellationSource::create();CHECK(local);
        f.fake->initial={CompletionKind::success,1};CHECK(f.port->read(1,1,5,local->token()));
        CHECK(local->request_cancel());std::array out{std::byte{0x99}};
        reject(f.port->take(out),Error::cancelled);CHECK(out[0]==std::byte{0x99});
    }
#ifdef _WIN32
    auto (*volatile native)(std::uint16_t,const detail::NativeAdmission&)noexcept=&detail::open_exclusive;
    CHECK(native!=nullptr); // Link only, no native call or actual device.
#endif
    std::cout<<"P03_02_TRANSPORT_PASS cancel_matrix="<<cases<<" buffer=4096 native_not_called=1\n";
}
