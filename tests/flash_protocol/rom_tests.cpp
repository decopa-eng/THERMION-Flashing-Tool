#include "rom_wire.hpp"
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>
using namespace thermion;
using namespace protocol::rom;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
using Bytes=std::vector<std::byte>;
std::byte b(unsigned n){return static_cast<std::byte>(n);}
Bytes bytes(std::initializer_list<unsigned> x){Bytes r;for(auto n:x)r.push_back(b(n));return r;}
template<class T>void reject(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
constexpr ReadFacts good{Claim::yes,Claim::yes,Claim::yes,0x400000};
Bytes wrap(const Bytes& raw){
    Bytes out{b(192)};
    for(auto x:raw){if(x==b(192)){out.push_back(b(219));out.push_back(b(220));}
        else if(x==b(219)){out.push_back(b(219));out.push_back(b(221));}else out.push_back(x);}
    out.push_back(b(192));return out;
}
Bytes read_response(){
    auto raw=bytes({1,14,68,0,0,0,0,0});
    for(unsigned n=0;n<64;++n)raw.push_back(b((n+190)&255u));
    raw.resize(76,b(0));return wrap(raw);
}
void positive(const core::CancellationToken& token){
    Exchange s;auto p=s.sync(0,100,token);CHECK(p);
    auto expected=bytes({192,0,8,36,0,0,0,0,0,7,7,18,32});
    expected.insert(expected.end(),32,b(85));expected.push_back(b(192));
    CHECK(p->size==expected.size()&&std::equal(expected.begin(),expected.end(),p->bytes.begin()));
    const auto ack=bytes({192,1,8,4,0,7,0,0,0,0,0,0,0,192});
    for(unsigned j=0;j<8;++j)for(auto x:ack)CHECK(s.feed(std::span(&x,1),1));
    const auto done=s.finish(2);CHECK(done&&done->size==0&&done->value==7);
    reject(s.finish(2),Error::retired);
    Exchange sec;auto q=sec.security(0,100,token);const auto req=bytes({192,0,20,0,0,0,0,0,0,192});
    CHECK(q&&q->size==req.size()&&std::equal(req.begin(),req.end(),q->bytes.begin()));
    auto raw=bytes({1,20,24,0,0,0,0,0});raw.resize(32,b(0));raw[20]=b(5);raw[8]=b(192);
    const auto w=wrap(raw);CHECK(sec.feed(w,1));auto info=sec.finish(2);
    CHECK(info&&info->size==20&&info->data[0]==b(192)); // raw evidence, never security admission
    const auto response=read_response();
    for(std::size_t split=0;split<=response.size();++split){
        Exchange e;auto r=e.read(good,0x3fffff,1,0,100,token);CHECK(r);
        const auto exact=bytes({192,0,14,8,0,0,0,0,0,255,255,63,0,1,0,0,0,192});
        CHECK(r->size==exact.size()&&std::equal(exact.begin(),exact.end(),r->bytes.begin()));
        CHECK(e.feed(std::span(response).first(split),1));
        CHECK(e.feed(std::span(response).subspan(split),2));
        const auto reply=e.finish(3);CHECK(reply&&reply->size==1&&reply->data[0]==b(190)&&reply->data[1]==b(0));
    }
    std::cout<<"ROM_FRAGMENT_CASES "<<response.size()+1<<"\n";
}
void negatives(const core::CancellationToken& token){
    unsigned masks=0;
    for(unsigned a=0;a<3;++a)for(unsigned c=0;c<3;++c)for(unsigned g=0;g<3;++g){
        Exchange e;auto r=e.read({static_cast<Claim>(a),static_cast<Claim>(c),static_cast<Claim>(g),0x400000},0,64,0,100,token);
        CHECK(r.has_value()==(a==2&&c==2&&g==2));++masks;
    }
    Exchange bounds;reject(bounds.read(good,0,0,0,100,token),Error::invalid);
    reject(bounds.read(good,0,65,0,100,token),Error::invalid);
    reject(bounds.read(good,0x3fffff,2,0,100,token),Error::invalid);
    reject(bounds.security(std::numeric_limits<core::Tick>::max(),1,token),Error::invalid);
    const auto goodwire=read_response();
    for(std::size_t cut=0;cut<goodwire.size();++cut){
        Exchange e;CHECK(e.read(good,0,64,0,100,token));CHECK(e.feed(std::span(goodwire).first(cut),1));
        reject(e.finish(2),Error::incomplete);
    }
    for(const auto& bad:{bytes({192,219,0}),bytes({1}),bytes({192,192}),bytes({192,1,8,4,0,0,0,0,0,0,0,0,0,192})}){
        Exchange e;CHECK(e.read(good,0,64,0,100,token));CHECK(!e.feed(bad,1));reject(e.finish(2),Error::retired);
    }
    {Exchange e;CHECK(e.read(good,0,64,0,100,token));Bytes huge(78,b(1));huge[0]=b(192);reject(e.feed(huge,1),Error::oversize);}
    {Exchange e;CHECK(e.read(good,0,64,0,100,token));CHECK(e.feed(goodwire,1));reject(e.feed(goodwire,2),Error::unexpected);}
    {Exchange e;CHECK(e.security(0,10,token));reject(e.feed({},10),Error::timeout);}
    {Exchange e;CHECK(e.security(5,10,token));reject(e.feed({},4),Error::regression);}
    {Exchange e;auto source=core::CancellationSource::create();CHECK(source);CHECK(e.security(0,100,source->token()));CHECK(source->request_cancel());reject(e.feed({},1),Error::cancelled);}
    {Exchange e;CHECK(e.security(0,100,token));auto raw=bytes({1,20,4,0,0,0,0,0,1,2,0,0});reject(e.feed(wrap(raw),1),Error::status);}
    {Exchange e;CHECK(e.sync(0,100,token));auto raw=bytes({1,8,4,0,0,0,0,0,0,0,0,0});reject(e.feed(wrap(raw),1),Error::unexpected);}
    // Independent literal header and payload, including every possible byte value.
    for(unsigned start=0;start<256;++start){
        auto raw=bytes({1,14,68,0,0,0,0,0});
        Bytes expected;for(unsigned k=0;k<64;++k)expected.push_back(b((start+k)&255u));
        raw.insert(raw.end(),expected.begin(),expected.end());raw.resize(76,b(0));
        Exchange e;CHECK(e.read(good,0,64,0,100,token));const auto w=wrap(raw);
        for(auto x:w)CHECK(e.feed(std::span(&x,1),1));
        const auto r=e.finish(2);CHECK(r&&r->size==64&&std::equal(expected.begin(),expected.end(),r->data.begin()));
    }
    for(unsigned k=0;k<4;++k){
        auto raw=bytes({1,14,68,0,0,0,0,0});raw.resize(76,b(0));raw[72+k]=b(1);
        Exchange e;CHECK(e.read(good,0,64,0,100,token));reject(e.feed(wrap(raw),1),Error::status);
    }
    {Exchange e;CHECK(e.read(good,0,64,0,100,token));auto raw=bytes({1,14,67,0,0,0,0,0});raw.resize(76,b(0));reject(e.feed(wrap(raw),1),Error::malformed);}
    {Exchange e;CHECK(e.security(0,100,token));auto raw=bytes({1,20,24,0,0,0,0,0});raw.resize(32,b(0));raw[20]=b(6);reject(e.feed(wrap(raw),1),Error::denied);}
    {Exchange e;CHECK(e.read(good,0,64,0,100,token));CHECK(e.feed(goodwire,1));const auto trailing=bytes({192});reject(e.feed(trailing,2),Error::unexpected);}
    {Exchange e;CHECK(e.sync(0,100,token));const auto ack=bytes({192,1,8,4,0,7,0,0,0,0,0,0,0,192});for(unsigned k=0;k<7;++k)CHECK(e.feed(ack,1));reject(e.finish(2),Error::incomplete);}
    {Exchange e;CHECK(e.sync(0,100,token));const auto ack=bytes({192,1,8,4,0,7,0,0,0,0,0,0,0,192});for(unsigned k=0;k<8;++k)CHECK(e.feed(ack,1));reject(e.feed(ack,2),Error::unexpected);}
    {Exchange e;auto source=core::CancellationSource::create();CHECK(source);CHECK(e.read(good,0,64,0,100,source->token()));CHECK(e.feed(goodwire,1));CHECK(source->request_cancel());reject(e.finish(2),Error::cancelled);}
    std::cout<<"ROM_BYTE_CASES 256\n";
    std::cout<<"ROM_CAPABILITY_CASES "<<masks<<" allowed=1\n";
}
int main(){auto source=core::CancellationSource::create();CHECK(source);positive(source->token());negatives(source->token());std::cout<<"P04_01_ROM_PASS offline_only=1\n";}
