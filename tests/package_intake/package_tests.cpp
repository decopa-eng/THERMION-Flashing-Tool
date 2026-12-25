#include "intake_detail.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
#include <algorithm>
#include <type_traits>
using namespace thermion;
using namespace package;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
std::string hex(platform::Sha256 h){
    constexpr char digits[]="0123456789abcdef";std::string s;
    for(auto b:h){auto n=std::to_integer<unsigned>(b);s+=digits[n>>4];s+=digits[n&15];}return s;
}
std::string manifest(std::string_view profile,std::span<const Identity,role_count> ids,bool reverse=false){
    constexpr std::array<std::string_view,5> roles{"bootloader","partition","nvs","ota_metadata","application"};
    std::string s="THERMION-PACKAGE-V1\n";s+=profile;s+='\n';
    for(std::size_t i=0;i<5;++i){const auto& id=ids[reverse?4-i:i];s+=roles[static_cast<std::size_t>(id.role)];s+='|';s+=id.name;s+='|';s+=std::to_string(id.offset);s+='|';s+=std::to_string(id.length);s+='|';s+=id.sha256;s+='\n';}return s;
}
int main(int argc,char** argv){
    static_assert(!std::is_default_constructible_v<Staged> && !std::is_copy_constructible_v<Staged>);
    auto source=core::CancellationSource::create();CHECK(source);auto token=source->token();
    std::vector<std::byte> data(1000000,std::byte{0x61});
    if(argc==2&&std::string_view(argv[1])=="--hash-fixtures"){
        for(unsigned p=0;p<2;++p){
            for(std::size_t n=0;n<=130;++n){auto h=platform::sha256(std::span(data).first(n),token);CHECK(h);std::cout<<p<<' '<<n<<' '<<hex(*h)<<'\n';}
            auto h=platform::sha256(data,token);CHECK(h);std::cout<<p<<' '<<data.size()<<' '<<hex(*h)<<'\n';
            for(std::size_t i=0;i<data.size();++i)data[i]=static_cast<std::byte>((i*37+i/13)%256);
        }
        return 0;
    }
    auto empty=platform::sha256({},token);CHECK(empty&&hex(*empty)=="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    auto big=platform::sha256(data,token);CHECK(big&&hex(*big)=="cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    std::array<std::array<std::byte,3>,5> b{};std::array<std::string,5> hashes{};
    std::array<Identity,5> ids{};std::array<Input,5> inputs{};
    constexpr std::array<std::string_view,5> names{"a.bin","b.bin","c.bin","d.bin","e.bin"};
    for(std::size_t i=0;i<5;++i){b[i].fill(static_cast<std::byte>(i+1));auto h=platform::sha256(b[i],token);CHECK(h);
        hashes[i]=hex(*h);ids[i]={static_cast<Role>(i),names[i],static_cast<std::uint32_t>(i*4096),3,hashes[i]};inputs[i]={names[i],b[i]};}
    auto m=manifest("synthetic",ids);
    const auto stage=[&](std::string_view s,std::span<const Input> files){return detail::stage_catalog(s,"synthetic",ids,files,token);};
    auto good=stage(m,inputs);CHECK(good&&good->size()==15);
    auto reordered=inputs;unsigned permutations=0;
    do{const auto r=stage(m,reordered);CHECK(r&&*r==*good);++permutations;}
    while(std::next_permutation(reordered.begin(),reordered.end(),[](const Input& a,const Input& z){return a.name<z.name;}));
    CHECK(permutations==120);
    CHECK(stage(manifest("synthetic",ids,true),inputs));
    for(std::size_t i=0;i<5;++i){b[i][0]=std::byte{0};CHECK((*good)[i*3]==static_cast<std::byte>(i+1));reject(stage(m,inputs),Error::digest);b[i][0]=static_cast<std::byte>(i+1);}
    for(std::size_t i=0;i<m.size();++i)reject(stage(std::string_view(m).substr(0,i),inputs),Error::manifest);
    reject(stage(m+"\n",inputs),Error::manifest);
    reject(stage(std::string(manifest_cap+1,'x'),inputs),Error::manifest);
    auto bad=m;bad[0]='X';reject(stage(bad,inputs),Error::manifest);
    bad=m;bad.insert(bad.find('\n'),"\r");reject(stage(bad,inputs),Error::manifest);
    bad=m;bad[bad.find("synthetic")]='\0';reject(stage(bad,inputs),Error::manifest);
    auto dup=inputs;dup[1]=dup[0];reject(stage(m,dup),Error::role);
    reject(stage(m,std::span(inputs).first(4)),Error::role);
    std::array<Input,6> extra{};std::copy(inputs.begin(),inputs.end(),extra.begin());extra[5]={"x.exe",b[0]};reject(stage(m,extra),Error::role);
    for(auto name:{"../a.bin","a.bin:ads","\\\\server\\a.bin","a.exe","A.bin","a.bin "}){auto x=inputs;x[0].name=name;reject(stage(m,x),Error::name);}
    auto wrong=inputs;wrong[0].bytes=wrong[0].bytes.first(2);reject(stage(m,wrong),Error::length);
    auto changed=ids;changed[0].offset=1;reject(stage(manifest("synthetic",changed),inputs),Error::manifest);
    changed=ids;changed[0].sha256=hashes[1];reject(stage(manifest("synthetic",changed),inputs),Error::manifest);
    changed=ids;changed[0].length=2;reject(stage(manifest("synthetic",changed),inputs),Error::manifest);
    changed=ids;changed[1]=changed[0];reject(stage(manifest("synthetic",changed),inputs),Error::role);
    reject(stage_factory(m,inputs,token),Error::manifest);
    const auto cat=factory_catalog();std::size_t total=0;for(const auto& id:cat)total+=id.length;CHECK(total==payload_bytes);
    const auto factory_manifest=manifest("panda-breath-c3-factory-v1",cat);
    reject(stage_factory(factory_manifest,inputs,token),Error::name);
    // Same pinned names and lengths, synthetic nonvendor bytes: hash must still reject.
    std::array<std::vector<std::byte>,5> forged{};std::array<Input,5> claimed{};
    for(std::size_t i=0;i<5;++i){forged[i].resize(cat[i].length,std::byte{0x5a});claimed[i]={cat[i].name,forged[i]};}
    reject(stage_factory(factory_manifest,claimed,token),Error::digest);
    auto invalid_profile=factory_manifest;invalid_profile[invalid_profile.find("panda-breath")]='X';
    reject(stage_factory(invalid_profile,claimed,token),Error::manifest);
    CHECK(source->request_cancel());reject(stage(m,inputs),Error::cancelled);CHECK(!platform::sha256(data,token));
    std::cout<<"P04_03_PACKAGE_PASS synthetic_only=1 manifest_truncations="<<m.size()<<" permutations="<<permutations<<"\n";
}
