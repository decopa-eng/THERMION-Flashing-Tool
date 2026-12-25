#include <thermion/planner/planner.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <vector>
using namespace thermion;
using namespace thermion::planner;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
using Buffer=std::vector<std::byte>;
void put(Buffer& b,std::size_t p,std::uint32_t v,unsigned n=4){for(unsigned i=0;i<n;++i)b[p+i]=static_cast<std::byte>((v>>(8*i))&255u);}
Buffer table(bool other=false){
    Buffer b(3072,std::byte{255});
    struct E{unsigned type,sub,off,len;const char* name;};
    const std::array<E,6> entries{{
        {1,2,0x9000,0x5000,"nvs"},{1,0,0xe000,0x2000,"otadata"},
        {0,16,0x10000,0x1e0000,"app0"},{0,17,0x1f0000,0x1e0000,"app1"},
        {1,130,0x3d0000,0x2f000,"spiffs"},{1,3,0x3ff000,0x1000,"coredump"}}};
    for(std::size_t i=0;i<entries.size();++i){
        const auto& e=entries[i];const auto p=i*32;std::fill_n(b.begin()+static_cast<std::ptrdiff_t>(p),32,std::byte{0});
        put(b,p,0x50aa,2);put(b,p+2,e.type,1);put(b,p+3,e.sub,1);put(b,p+4,e.off);put(b,p+8,e.len);
        for(std::size_t k=0;e.name[k]!='\0';++k)b[p+12+k]=static_cast<std::byte>(static_cast<unsigned char>(e.name[k]));
    }
    if(other)b[12]=std::byte{'x'};
    put(b,192,0xebeb,2);std::fill_n(b.begin()+208,16,std::byte{0x42});return b;
}
// Test-only oracle recognizes the exact two synthetic table prefixes and marker.
class Oracle final:public image::DigestVerifier {
public:
    Buffer normal=table(),other=table(true);
    bool unavailable=false;
    image::DigestResult verify(image::Algorithm a,image::Bytes b,image::Bytes digest)const noexcept override{
        if(unavailable)return image::DigestResult::unavailable;
        if(a!=image::Algorithm::md5||b.size()!=192||digest.size()!=16)return image::DigestResult::mismatch;
        const bool ok=(std::equal(b.begin(),b.end(),normal.begin())||std::equal(b.begin(),b.end(),other.begin()))&&
            std::all_of(digest.begin(),digest.end(),[](auto x){return x==std::byte{0x42};});
        return ok?image::DigestResult::match:image::DigestResult::mismatch;
    }
};
Buffer desired(){
    Buffer b(payload_bytes,std::byte{0x55});const auto p=table();
    std::copy(p.begin(),p.end(),b.begin()+catalog[0].bytes);
    const auto n=catalog[0].bytes+catalog[1].bytes;
    std::fill_n(b.begin()+n,catalog[2].bytes+catalog[3].bytes,std::byte{255});return b;
}
Buffer before_image(const Buffer& p){
    Buffer b(geometry,std::byte{0x37});std::size_t n=0;
    for(auto s:catalog){std::copy_n(p.begin()+static_cast<std::ptrdiff_t>(n),s.bytes,b.begin()+s.offset);n+=s.bytes;}
    return b;
}
core::OwnedBytes own(const Buffer& b){auto p=core::OwnedBytes::copy_of(b,b.size());CHECK(p);return std::move(*p);}
policy::PlanningFacts facts(std::uint32_t erase=sector){
    using enum policy::Observation;return {yes,yes,yes,yes,yes,erase};
}
Result<Plan> run(const Buffer& b,const Buffer& p,Variant v,const policy::PlanningFacts& f,
    bool repair,const Oracle& oracle,const core::CancellationToken& token){
    return make_plan(own(b),own(p),v,f,repair,oracle,token);
}
template<class T>void reject(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
void verify_whole(const Plan& plan,const Buffer& before,const Buffer& expected){
    Buffer chunk(65536),old(65536);
    for(std::uint32_t off=0;off<geometry;off+=65536){
        CHECK(plan.expected_after(off,chunk));CHECK(plan.before(off,old));
        CHECK(std::equal(chunk.begin(),chunk.end(),expected.begin()+off));
        CHECK(std::equal(old.begin(),old.end(),before.begin()+off));
    }
}
int main(){
    auto source=core::CancellationSource::create();CHECK(source);const auto token=source->token();
    Oracle oracle;const auto p=desired();const auto clean=before_image(p);
    auto zero=run(clean,p,Variant::factory,facts(),false,oracle,token);CHECK(zero&&zero->valid());
    CHECK(zero->blocks().empty()&&zero->summary().changed_bytes==0&&zero->summary().selected_bytes==payload_bytes);
    verify_whole(*zero,clean,clean);
    auto b=clean;
    // Make every role differ, including the table (structural corruption); leave all retained bytes alone.
    for(auto s:catalog)std::fill_n(b.begin()+s.offset,s.bytes,std::byte{0});
    auto all=run(b,p,Variant::factory,facts(),true,oracle,token);CHECK(all);
    const auto sum=all->summary();
    CHECK(sum.blocks==336&&sum.erase_bytes==1376256&&sum.retained_in_erase==4688);
    CHECK(sum.nvs_selected&&sum.nvs_changes&&sum.ota_selected&&sum.retained_ota1_risk&&sum.current_layout_invalid);
    verify_whole(*all,b,clean);
    const auto blocks=all->blocks();CHECK(blocks.back().phase==Phase::boot_selection);
    for(std::size_t i=1;i<blocks.size();++i)CHECK(blocks[i-1].phase<=blocks[i].phase);
    // Apply model output to only changed full blocks; independently compare all 4 MiB.
    auto applied=b;Buffer tmp(4096);
    for(const auto& x:blocks){CHECK(x.bytes==4096&&all->expected_after(x.offset,tmp));std::copy(tmp.begin(),tmp.end(),applied.begin()+x.offset);}
    CHECK(applied==clean);
    reject(run(b,p,Variant::factory,facts(),false,oracle,token),Error::layout_unverified);
    reject(run(b,p,Variant::nvs_reset,facts(),true,oracle,token),Error::layout_unverified);
    auto repaired=run(b,p,Variant::partition_repair,facts(),true,oracle,token);CHECK(repaired&&repaired->blocks().size()==1);
    auto partition_only=b;std::copy_n(clean.begin()+0x8000,3072,partition_only.begin()+0x8000);verify_whole(*repaired,b,partition_only);
    // Different but structurally valid table cannot silently change the layout.
    auto different=clean;auto t=table(true);std::copy(t.begin(),t.end(),different.begin()+0x8000);
    reject(run(different,p,Variant::factory,facts(),true,oracle,token),Error::layout_mismatch);
    // Differential one-byte change at each role tail, including retained sector tails.
    for(const auto& s:catalog){
        auto changed=clean;changed[s.offset+s.bytes-1]^=std::byte{1};
        auto plan=run(changed,p,Variant::factory,facts(),true,oracle,token);CHECK(plan);
        CHECK(plan->blocks().size()==1&&plan->summary().changed_bytes==1&&plan->blocks()[0].role==s.role);
        verify_whole(*plan,changed,clean);
    }
    auto app=clean;app[catalog[4].offset+17]^=std::byte{1};
    auto wide=run(app,p,Variant::application_repair,facts(65536),false,oracle,token);CHECK(wide);
    CHECK(wide->blocks().size()==1&&wide->blocks()[0].bytes==65536);
    verify_whole(*wide,app,clean);
    auto tail=clean;tail[catalog[4].offset+catalog[4].bytes-1]^=std::byte{1};
    auto wide_tail=run(tail,p,Variant::application_repair,facts(65536),false,oracle,token);CHECK(wide_tail);
    CHECK(wide_tail->blocks().size()==1&&wide_tail->summary().retained_in_erase>0);
    verify_whole(*wide_tail,tail,clean);
    auto no_selected=clean;no_selected[0x1f0000]^=std::byte{1};no_selected[0x9000]^=std::byte{1};
    auto zero_app=run(no_selected,p,Variant::application_repair,facts(),false,oracle,token);
    CHECK(zero_app&&zero_app->blocks().empty());verify_whole(*zero_app,no_selected,no_selected);
    auto boot=clean;boot[0]^=std::byte{1};
    reject(run(boot,p,Variant::bootloader_repair,facts(65536),false,oracle,token),Error::erase_footprint);
    auto nvs=clean;nvs[0x9000]^=std::byte{1};nvs[0x10000]^=std::byte{1};nvs[0xe000]^=std::byte{1};
    auto nv=run(nvs,p,Variant::nvs_reset,facts(),false,oracle,token);CHECK(nv&&nv->blocks().size()==1&&nv->summary().nvs_changes);
    auto nv_expected=nvs;nv_expected[0x9000]=clean[0x9000];verify_whole(*nv,nvs,nv_expected);
    auto ota=run(nvs,p,Variant::ota_recovery,facts(),false,oracle,token);CHECK(ota&&ota->blocks().size()==2);
    CHECK(ota->blocks()[0].role==Role::application&&ota->blocks()[1].role==Role::ota_metadata);
    auto ota_expected=clean;ota_expected[0x9000]=nvs[0x9000];verify_whole(*ota,nvs,ota_expected);
    auto bl=run(boot,p,Variant::bootloader_repair,facts(),false,oracle,token);CHECK(bl&&bl->blocks().size()==1);
    reject(run(clean,p,Variant::preserve_configuration,facts(),false,oracle,token),Error::unsupported);
    reject(run(clean,p,static_cast<Variant>(255),facts(),false,oracle,token),Error::unsupported);
    for(auto e:{0u,2048u,4097u,131072u})reject(run(clean,p,Variant::factory,facts(e),false,oracle,token),Error::erase_footprint);
    using O=policy::Observation;
    for(auto v:{O::unknown,O::no,static_cast<O>(255)}){
        auto f=facts();f.catalog_match=v;reject(run(clean,p,Variant::factory,f,false,oracle,token),Error::incomplete);
        f=facts();f.complete_snapshot=v;reject(run(clean,p,Variant::factory,f,false,oracle,token),Error::incomplete);
        f=facts();f.fixed_erase_footprint=v;reject(run(clean,p,Variant::factory,f,false,oracle,token),Error::erase_footprint);
        f=facts();f.full_block_rewrite=v;reject(run(clean,p,Variant::factory,f,false,oracle,token),Error::erase_footprint);
        f=facts();f.full_readback=v;reject(run(clean,p,Variant::factory,f,false,oracle,token),Error::erase_footprint);
    }
    auto bad=p;bad[catalog[0].bytes+catalog[1].bytes]=std::byte{0};
    reject(run(clean,bad,Variant::factory,facts(),false,oracle,token),Error::malformed_payload);
    bad=p;bad[catalog[0].bytes]=std::byte{0};reject(run(clean,bad,Variant::factory,facts(),false,oracle,token),Error::layout_unverified);
    bad=p;bad.pop_back();reject(run(clean,bad,Variant::factory,facts(),false,oracle,token),Error::incomplete);
    auto short_snapshot=clean;short_snapshot.pop_back();reject(run(short_snapshot,p,Variant::factory,facts(),false,oracle,token),Error::incomplete);
    oracle.unavailable=true;reject(run(clean,p,Variant::factory,facts(),true,oracle,token),Error::layout_unverified);oracle.unavailable=false;
    CHECK(zero->expected_after(geometry,{}));reject(zero->expected_after(geometry,tmp),Error::invalid_range);
    Buffer excessive(65537);reject(zero->expected_after(0,excessive),Error::invalid_range);
    auto moved=std::move(*zero);CHECK(moved.valid()&&!zero->valid()&&zero->blocks().empty());
    reject(zero->expected_after(0,tmp),Error::incomplete);
    // Seeded independent expected-byte model, all six variants. No real image bytes.
    constexpr std::array variants{Variant::factory,Variant::bootloader_repair,Variant::partition_repair,
        Variant::nvs_reset,Variant::ota_recovery,Variant::application_repair};
    constexpr std::array<unsigned,6> masks{31,1,2,4,24,16};
    std::uint32_t rng=0x31a4b2c7u;
    for(std::size_t k=0;k<24;++k){
        auto input=clean;const auto idx=k%variants.size();
        for(unsigned n=0;n<32;++n){
            rng=rng*1664525u+1013904223u;
            // Keep current partition valid for selective variants, exercise other role and retained bytes.
            const auto& r=catalog[(rng>>16)%catalog.size()];
            if(r.role!=Role::partition)input[r.offset+rng%r.bytes]^=std::byte{1};
            input[0x1f0000+rng%0x210000]^=std::byte{1};
        }
        auto expected=input;std::size_t pos=0;
        for(std::size_t j=0;j<catalog.size();++j){
            const auto& r=catalog[j];
            if((masks[idx]&(1u<<j))!=0)std::copy_n(p.begin()+static_cast<std::ptrdiff_t>(pos),r.bytes,expected.begin()+r.offset);
            pos+=r.bytes;
        }
        auto result=run(input,p,variants[idx],facts(),false,oracle,token);CHECK(result);
        verify_whole(*result,input,expected);
        auto replay=input;std::uint64_t count=0,retained=0;
        for(std::uint32_t off=0;off<geometry;off+=sector){
            const auto end=off+sector;
            if(!std::equal(input.begin()+off,input.begin()+end,expected.begin()+off))++count;
        }
        for(const auto& x:result->blocks()){
            CHECK(result->expected_after(x.offset,tmp));
            std::copy(tmp.begin(),tmp.end(),replay.begin()+x.offset);
            retained+=x.retained_bytes;
        }
        CHECK(replay==expected&&count==result->summary().blocks&&retained==result->summary().retained_in_erase);
    }
    std::cout<<"PLANNER_SEEDED_CASES 24\n";
    CHECK(source->request_cancel());reject(run(clean,p,Variant::factory,facts(),false,oracle,token),Error::cancelled);
    std::cout<<"P02_03_PLANNER_PASS factory_blocks=336 retained_tail=4688 geometry=4194304 variants=6\n";
}
