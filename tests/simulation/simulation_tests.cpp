#include <thermion/simulation/simulator.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
using namespace thermion;
using namespace thermion::simulation;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
using Buffer=std::vector<std::byte>;
template<class T>void reject(const Result<T>& x,Error e){CHECK(!x&&x.error()==e);}
constexpr Profile p{17,8192,4096,256,256};
std::unique_ptr<Flash> create(Bytes b,std::span<const Scheduled> s={}){
    auto f=Flash::create(p,b,s);CHECK(f);return std::move(*f);
}
void read_equals(Flash& f,Flash::Session s,Bytes expected,const core::CancellationToken& c){
    Buffer out(expected.size());CHECK(f.read(s,0,out,c));CHECK(std::equal(out.begin(),out.end(),expected.begin(),expected.end()));
}
void bounds(const core::CancellationToken& c){
    Buffer initial(p.geometry,std::byte{255});auto f=create(initial);auto s=f->connect();CHECK(s);
    reject(f->connect(),Error::invalid);auto other=create(initial);auto os=other->connect();CHECK(os);
    Buffer data(256,std::byte{0x35}),out(1);
    reject(f->read(*os,0,out,c),Error::stale);
    reject(f->erase(*s,0,0,c),Error::bounds);reject(f->erase(*s,1,4096,c),Error::bounds);
    reject(f->erase(*s,8192,4096,c),Error::bounds);reject(f->write(*s,1,data,c),Error::bounds);
    reject(f->read(*s,0xffffffffu,out,c),Error::bounds);reject(f->read(*s,0,{},c),Error::bounds);
    CHECK(f->attempts()==0);CHECK(f->write(*s,0,data,c));
    Buffer bad(1,std::byte{255});reject(f->write(*s,0,bad,c),Error::needs_erase);
    std::copy(data.begin(),data.end(),initial.begin());read_equals(*f,*s,initial,c);
    CHECK(f->erase(*s,0,4096,c));std::fill_n(initial.begin(),4096,std::byte{255});read_equals(*f,*s,initial,c);
    f->disconnect();reject(f->read(*s,0,out,c),Error::offline);auto fresh=f->connect();CHECK(fresh&&fresh->generation()!=s->generation());
    reject(f->write(*s,0,data,c),Error::stale);read_equals(*f,*fresh,initial,c);
    auto invalid=p;invalid.page_size=3;reject(Flash::create(invalid,initial),Error::invalid);
    const std::array<Scheduled,2> unordered{{{2,Fault::timeout_before,0},{1,Fault::timeout_before,0}}};
    reject(Flash::create(p,initial,unordered),Error::invalid);
}
void faults(const core::CancellationToken& c){
    constexpr std::array kinds{Fault::timeout_before,Fault::ack_without_effect,Fault::partial_disconnect,
        Fault::complete_disconnect,Fault::corrupt_read,Fault::disconnect_before};
    std::size_t cases=0;
    for(auto kind:kinds)for(bool erase:{false,true})for(auto prefix:{0u,1u,128u,4096u}){
        if(kind!=Fault::partial_disconnect&&prefix!=0)continue;
        Buffer initial(p.geometry,erase?std::byte{0}:std::byte{255}),data(256,std::byte{0x35});
        const std::array<Scheduled,1> schedule{{{1,kind,prefix}}};
        auto f=create(initial,schedule);auto s=f->connect();CHECK(s);
        const auto result=erase?f->erase(*s,0,4096,c):f->write(*s,0,data,c);
        if(kind==Fault::ack_without_effect)CHECK(result);
        else if(kind==Fault::timeout_before)reject(result,Error::timeout);
        else if(kind==Fault::corrupt_read)reject(result,Error::mismatch);
        else reject(result,Error::disconnected);
        if(kind==Fault::partial_disconnect||kind==Fault::complete_disconnect||kind==Fault::disconnect_before){
            auto fresh=f->connect();CHECK(fresh);Buffer one(1);reject(f->read(*s,0,one,c),Error::stale);s=*fresh;
        }
        auto expected=initial;
        const auto length=erase?4096u:256u;
        if(kind==Fault::partial_disconnect||kind==Fault::complete_disconnect)
            std::fill_n(expected.begin(),kind==Fault::partial_disconnect?std::min(prefix,length):length,
                erase?std::byte{255}:std::byte{0x35});
        read_equals(*f,*s,expected,c);++cases;
    }
    Buffer initial(p.geometry,std::byte{0x55});
    const std::array<Scheduled,1> corruption{{{1,Fault::corrupt_read,0}}};
    auto f=create(initial,corruption);auto s=f->connect();CHECK(s);Buffer out(32);
    CHECK(f->read(*s,0,out,c)&&out[0]==std::byte{0x54});read_equals(*f,*s,initial,c);
    std::cout<<"SIM_FAULT_MATRIX "<<cases<<"\n";
}
void bit_transitions(const core::CancellationToken& c){
    const Profile tiny{19,1,1,1,1}; // Exhaustive one-byte abstract model, not physical geometry.
    std::array initial{std::byte{255}},data{std::byte{0}},out{std::byte{0}};
    auto f=Flash::create(tiny,initial);CHECK(f);auto s=(*f)->connect();CHECK(s);
    for(unsigned old=0;old<256;++old)for(unsigned next=0;next<256;++next){
        CHECK((*f)->erase(*s,0,1,c));data[0]=static_cast<std::byte>(old);CHECK((*f)->write(*s,0,data,c));
        data[0]=static_cast<std::byte>(next);const auto r=(*f)->write(*s,0,data,c);
        const bool allowed=(old&next)==next;
        if(allowed)CHECK(r);else reject(r,Error::needs_erase);
        CHECK((*f)->read(*s,0,out,c)&&out[0]==static_cast<std::byte>(allowed?next:old));
    }
    std::cout<<"SIM_BIT_PAIRS 65536\n";
}
void full_geometry(const core::CancellationToken& c){
    const Profile full{23,0x400000,4096,256,256};
    Buffer initial(full.geometry,std::byte{0x36}),chunk(65536);
    const std::array<Scheduled,1> schedule{{{1,Fault::ack_without_effect,0}}};
    auto f=Flash::create(full,initial,schedule);CHECK(f);auto s=(*f)->connect();CHECK(s);
    CHECK((*f)->erase(*s,0x3ff000,4096,c)); // False ACK must not alter even one byte.
    for(std::uint32_t off=0;off<full.geometry;off+=65536){
        CHECK((*f)->read(*s,off,chunk,c));
        CHECK(std::equal(chunk.begin(),chunk.end(),initial.begin()+off));
    }
    CHECK((*f)->erase(*s,0x3ff000,4096,c));std::fill_n(initial.begin()+0x3ff000,4096,std::byte{255});
    for(std::uint32_t off=0;off<full.geometry;off+=65536){
        CHECK((*f)->read(*s,off,chunk,c));
        CHECK(std::equal(chunk.begin(),chunk.end(),initial.begin()+off));
    }
    std::cout<<"SIM_FULL_GEOMETRY 4194304\n";
}
void seeded(const core::CancellationToken& c){
    std::uint32_t seed=0x4a0713b1u;
    for(unsigned k=0;k<64;++k){
        seed=seed*1664525u+1013904223u;
        const auto prefix=seed%257u;
        const std::array<Scheduled,1> schedule{{{2,Fault::partial_disconnect,prefix}}};
        Buffer initial(p.geometry,std::byte{0xff}),data(256,static_cast<std::byte>(seed&255u));
        auto f=create(initial,schedule);auto s=f->connect();CHECK(s);
        CHECK(f->write(*s,0,data,c));
        reject(f->write(*s,256,data,c),Error::disconnected);
        auto fresh=f->connect();CHECK(fresh);std::copy(data.begin(),data.end(),initial.begin());
        std::copy_n(data.begin(),prefix,initial.begin()+256);read_equals(*f,*fresh,initial,c);
    }
    std::cout<<"SIM_SEEDED_CASES 64\n";
}
Frame frame(unsigned n){Frame x{};x.size=1;x.data[0]=static_cast<std::byte>(n);return x;}
void wire(const core::CancellationToken& c){
    auto reply=frame(9);reply.size=3;reply.data[1]=std::byte{8};reply.data[2]=std::byte{7};
    const std::array<Exchange,4> script{{{frame(1),reply,10,false,false},
        {frame(2),{},0,true,false},{frame(3),{},5,false,true},{frame(4),frame(5),0,false,false}}};
    auto w=Wire::create(script);CHECK(w);auto g=(*w)->connect();CHECK(g);
    std::array one{std::byte{1}},two{std::byte{2}},three{std::byte{3}},four{std::byte{4}},out{std::byte{0}};
    auto second=Wire::create(script);CHECK(second);auto foreign=(*second)->connect();CHECK(foreign);
    reject((*w)->send(*foreign,one,c),Error::stale);
    reject((*w)->send(*g,two,c),Error::mismatch);CHECK((*w)->consumed()==0);
    CHECK((*w)->send(*g,one,c));reject((*w)->send(*g,two,c),Error::invalid);
    reject((*w)->receive(*g,out,c),Error::timeout);CHECK((*w)->advance(9));
    reject((*w)->receive(*g,out,c),Error::timeout);CHECK((*w)->advance(1));
    for(unsigned n:{9u,8u,7u})CHECK((*w)->receive(*g,out,c)==1&&out[0]==static_cast<std::byte>(n));
    CHECK((*w)->send(*g,two,c));reject((*w)->receive(*g,out,c),Error::timeout);
    CHECK((*w)->send(*g,three,c));CHECK((*w)->advance(5));reject((*w)->receive(*g,out,c),Error::disconnected);
    auto fresh=(*w)->connect();CHECK(fresh&&fresh->generation()!=g->generation());
    reject((*w)->receive(*g,out,c),Error::stale);CHECK((*w)->send(*fresh,four,c));
    CHECK((*w)->receive(*fresh,out,c)==1&&out[0]==std::byte{5});
    reject((*w)->send(*fresh,four,c),Error::exhausted);
    VirtualClock clock(std::numeric_limits<core::Tick>::max()-1);CHECK(clock.advance(1));
    reject(clock.advance(1),Error::clock_overflow);CHECK(clock.now()==std::numeric_limits<core::Tick>::max());
}
int main(){
    auto source=core::CancellationSource::create();CHECK(source);const auto token=source->token();
    bounds(token);faults(token);bit_transitions(token);full_geometry(token);seeded(token);wire(token);
    Buffer initial(p.geometry,std::byte{255}),one(1,std::byte{0});
    auto f=create(initial);auto s=f->connect();CHECK(s);CHECK(source->request_cancel());
    reject(f->write(*s,0,one,token),Error::cancelled);CHECK(f->attempts()==0);
    std::cout<<"P02_04_SIMULATION_PASS\n";
}
