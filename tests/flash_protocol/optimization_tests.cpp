#include "optimization.hpp"
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <limits>
using namespace thermion;
using namespace protocol::optimization;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
constexpr Facts yes{Evidence::yes,Evidence::yes,Evidence::yes,Evidence::yes,Evidence::yes};
void fixture(std::span<const std::byte> in,const core::CancellationToken& token,bool emit){
    const auto r=encode(in,token);CHECK(r&&r->size<=in.size()+11);
    const auto again=encode(in,token);CHECK(again&&again->size==r->size&&again->data==r->data);
    if(emit){
        constexpr char hex[]="0123456789abcdef";
        const auto print=[&](std::span<const std::byte> s){for(auto x:s){auto n=std::to_integer<unsigned>(x);std::cout<<hex[n>>4]<<hex[n&15];}};
        print(in);std::cout<<' ';print(std::span(r->data).first(r->size));std::cout<<'\n';
    }
}
int main(int argc,char** argv){
    auto source=core::CancellationSource::create();CHECK(source);const auto token=source->token();
    const bool emit=argc==2&&std::string_view(argv[1])=="--fixtures";
    std::array<std::byte,input_cap> input{};
    for(unsigned pattern=0;pattern<4;++pattern){
        for(std::size_t i=0;i<input.size();++i)input[i]=static_cast<std::byte>(pattern==0?0:pattern==1?255:pattern==2?i%256:(i*37+i/13)%256);
        for(std::size_t n:{1u,2u,3u,4u,10u,11u,12u,257u,258u,259u,260u,1024u,4095u,4096u})
            fixture(std::span(input).first(n),token,emit);
    }
    // All DEFLATE run lengths (including exact 258) and literal values.
    for(unsigned n=3;n<=258;++n){input.fill(std::byte{0xa5});fixture(std::span(input).first(n+1),token,emit);}
    for(unsigned n=0;n<256;++n){input.fill(static_cast<std::byte>(n));fixture(std::span(input).first(17),token,emit);}
    input.fill(std::byte{0xff});const auto repeated=encode(input,token);CHECK(repeated&&repeated->compressed&&repeated->size<64);
    reject(encode({},token),Error::invalid);
    std::array<std::byte,input_cap+1> too_large{};reject(encode(too_large,token),Error::invalid);
    if(emit)return 0;
    unsigned combinations=0;
    for(unsigned mask=0;mask<243;++mask){
        unsigned m=mask;Facts f{};Evidence* fields[]{&f.security,&f.geometry,&f.identity,&f.isolation,&f.link_profile};
        for(auto* x:fields){*x=static_cast<Evidence>(m%3);m/=3;}
        Negotiation n;auto p=n.begin(Engine::rom,f,1,1,0,100,token);CHECK(p.has_value()==(mask==242));++combinations;
        Negotiation stub;reject(stub.begin(Engine::stub,f,1,1,0,100,token),Error::denied);
    }
    static_assert(!stub_admitted);
    static_assert(availability(Engine::rom)==EngineAvailability::rom_host_model_only);
    static_assert(availability(Engine::stub)==EngineAvailability::stub_reference_only);
    static_assert(availability(static_cast<Engine>(99))==EngineAvailability::unsupported);
    unsigned extra_denials=0;
    {Negotiation n;reject(n.begin(static_cast<Engine>(99),yes,1,0,0,10,token),Error::denied);++extra_denials;}
    for(unsigned i=0;i<5;++i){
        auto f=yes;Evidence* fields[]{&f.security,&f.geometry,&f.identity,&f.isolation,&f.link_profile};
        *fields[i]=static_cast<Evidence>(99);Negotiation n;
        reject(n.begin(Engine::rom,f,1,0,0,10,token),Error::denied);++extra_denials;
    }
    for(const auto duration:{core::Tick{0},core::Tick{10000001}}){
        Negotiation n;reject(n.begin(Engine::rom,yes,1,0,0,duration,token),Error::invalid);++extra_denials;
    }
    {Negotiation n;auto p=n.begin(Engine::rom,yes,1,0,0,10000000,token);CHECK(p);
     CHECK(n.confirm(*p,1,Evidence::yes,Evidence::yes,9999999));}
    for(const bool reply_bad:{false,true}){
        Negotiation n;auto p=n.begin(Engine::rom,yes,1,0,0,10,token);CHECK(p);
        reject(n.confirm(*p,1,reply_bad?static_cast<Evidence>(99):Evidence::yes,
            reply_bad?Evidence::yes:static_cast<Evidence>(99),1),Error::denied);++extra_denials;
    }
    CHECK(extra_denials==10);
    std::cout<<"F021_CAPABILITY_MATRIX_PASS rom_model=1 stub_reference=1 unsupported=1 boundary_positive=1 denials="<<extra_denials<<"\n";
    for(unsigned rate=0;rate<rates.size();++rate)for(unsigned a=0;a<3;++a)for(unsigned b=0;b<3;++b){
        Negotiation n;auto p=n.begin(Engine::rom,yes,7,rate,0,10,token);CHECK(p);
        auto r=n.confirm(*p,7,static_cast<Evidence>(a),static_cast<Evidence>(b),1);
        CHECK(r.has_value()==(a==2&&b==2));if(r)CHECK(*r==rates[rate]);
        reject(n.confirm(*p,7,Evidence::yes,Evidence::yes,2),Error::retired);
        reject(n.begin(Engine::rom,yes,7,0,2,10,token),Error::retired);
    }
    {Negotiation a,b;auto p=a.begin(Engine::rom,yes,7,2,0,10,token);auto q=b.begin(Engine::rom,yes,7,2,0,10,token);CHECK(p&&q);
      reject(b.confirm(*p,7,Evidence::yes,Evidence::yes,1),Error::stale);reject(b.confirm(*q,7,Evidence::yes,Evidence::yes,2),Error::retired);}
    {Negotiation n;auto p=n.begin(Engine::rom,yes,7,2,0,10,token);CHECK(p);reject(n.confirm(*p,8,Evidence::yes,Evidence::yes,1),Error::stale);}
    {Negotiation n;auto p=n.begin(Engine::rom,yes,7,2,0,10,token);CHECK(p);reject(n.confirm(*p,7,Evidence::yes,Evidence::yes,10),Error::timeout);}
    {Negotiation n;auto p=n.begin(Engine::rom,yes,7,2,5,10,token);CHECK(p);reject(n.confirm(*p,7,Evidence::yes,Evidence::yes,4),Error::regression);}
    {Negotiation n;auto p=n.begin(Engine::rom,yes,7,2,0,10,token);CHECK(p);n.invalidate();reject(n.confirm(*p,7,Evidence::yes,Evidence::yes,1),Error::retired);}
    {Negotiation n;reject(n.begin(Engine::rom,yes,0,0,0,10,token),Error::invalid);reject(n.begin(Engine::rom,yes,1,3,0,10,token),Error::invalid);reject(n.begin(Engine::rom,yes,1,0,std::numeric_limits<core::Tick>::max(),10,token),Error::invalid);}
    {Negotiation n;auto p=n.begin(Engine::rom,yes,7,2,0,10,token);CHECK(p);CHECK(source->request_cancel());reject(n.confirm(*p,7,Evidence::yes,Evidence::yes,1),Error::cancelled);reject(encode(input,token),Error::cancelled);}
    std::cout<<"P04_02_OPTIMIZATION_PASS capability_cases="<<combinations<<" stub_denied=243 negotiation_cases=27 codec_fixtures=568\n";
}
