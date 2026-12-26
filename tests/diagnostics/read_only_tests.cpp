#include <thermion/diagnostics/read_only.hpp>
#include <cstdlib>
#include <iostream>
#include <algorithm>
#include <string>
namespace d=thermion::diagnostics;
namespace b=thermion::backup;
namespace c=thermion::core;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
std::span<const std::byte> bytes(std::string_view s){return std::as_bytes(std::span<const char>(s.data(),s.size()));}
struct Source final:b::ReadModel{
    b::Identity identity{1,2,3,4,5,b::geometry};
    std::byte marker{1};
    bool qualified(const b::Identity& x,b::Kind)const noexcept override{return x==identity;}
    b::Result<std::size_t> read(const b::Identity&,std::uint32_t off,std::span<std::byte> out)noexcept override{
        std::fill(out.begin(),out.end(),std::byte{0x55});if(off==0)out[0]=marker;return out.size();
    }
};
struct Store final:b::StoreModel{
    std::vector<std::byte> data;bool active{},published{};
    b::StorageFacts facts()const noexcept override{return {true,true,true,true,true};}
    b::Result<std::uint64_t> free_bytes()const noexcept override{return 10000000u;}
    b::Result<void> begin(std::uint64_t,std::size_t n)noexcept override{
        if(active||published)return std::unexpected(b::Error::collision);
        try{data.reserve(n);active=true;return {};}catch(...){return std::unexpected(b::Error::allocation);}
    }
    b::Result<std::size_t> append(std::span<const std::byte> s)noexcept override{try{data.insert(data.end(),s.begin(),s.end());return s.size();}catch(...){return std::unexpected(b::Error::allocation);}}
    b::Result<void> seal()noexcept override{return {};}
    b::Result<std::size_t> staged_size()const noexcept override{return data.size();}
    b::Result<std::size_t> read_staged(std::size_t off,std::span<std::byte> s)noexcept override{
        if(off>data.size()||s.size()>data.size()-off)return std::unexpected(b::Error::io);
        std::copy_n(data.begin()+static_cast<std::ptrdiff_t>(off),s.size(),s.begin());return s.size();
    }
    b::Result<void> publish_new()noexcept override{published=true;return {};}
    void abandon_staging()noexcept override{active=false;}
    b::Result<std::size_t> committed_size(std::uint64_t)const noexcept override{if(!published)return std::unexpected(b::Error::io);return data.size();}
    b::Result<std::size_t> read_committed(std::uint64_t,std::size_t off,std::span<std::byte> s)noexcept override{return read_staged(off,s);}
};
// Independently assembled synthetic ELF32 core; no vendor or device data.
std::vector<std::byte> core_fixture(){
    std::vector<std::byte> x(140);
    const auto put=[&](std::size_t at,std::uint32_t v,unsigned n){
        for(unsigned i=0;i<n;++i)x[at+i]=static_cast<std::byte>((v>>(8u*i))&255u);
    };
    put(0,0x464c457f,4);put(4,0x010101,3);
    put(16,4,2);put(18,243,2);put(20,1,4);put(28,52,4);
    put(40,52,2);put(42,32,2);put(44,2,2);
    put(52,1,4);put(56,116,4);put(60,0x3fc80000,4);put(68,4,4);put(72,8,4);put(80,4,4);
    put(84,4,4);put(88,120,4);put(100,20,4);put(112,4,4);
    put(120,4,4);put(124,4,4);put(128,1,4);put(132,0x00545354,4);put(136,0x12345678,4);
    return x;
}
unsigned dump_checks(){
    using S=d::DumpStatus;
    const auto good=core_fixture();
    CHECK(d::inspect_crash_dump(good)==S::elf32_riscv_structure_only);
    unsigned denials=0;
    for(std::size_t n=0;n<good.size();++n){
        CHECK(d::inspect_crash_dump(std::span(good).first(n))!=S::elf32_riscv_structure_only);++denials;
    }
    struct Mutation{std::size_t off;std::uint32_t value;unsigned size;};
    constexpr std::array cases{
        Mutation{4,2,1},Mutation{5,2,1},Mutation{6,0,1},Mutation{16,2,2},Mutation{18,94,2},
        Mutation{20,2,4},Mutation{24,1,4},Mutation{28,0,4},Mutation{28,0xffffffffu,4},
        Mutation{32,52,4},Mutation{40,51,2},Mutation{42,31,2},Mutation{44,0,2},Mutation{44,129,2},
        Mutation{46,39,2},Mutation{48,1,2},Mutation{50,1,2},Mutation{52,2,4},Mutation{56,52,4},
        Mutation{56,0xffffffffu,4},Mutation{60,0xfffffffcu,4},Mutation{68,0,4},Mutation{68,9,4},
        Mutation{68,0xffffffffu,4},Mutation{72,3,4},Mutation{80,3,4},Mutation{60,0x3fc80001,4},
        Mutation{84,1,4},Mutation{88,116,4},Mutation{88,121,4},Mutation{100,11,4},Mutation{100,19,4},
        Mutation{120,0xffffffffu,4},Mutation{124,0xffffffffu,4},Mutation{120,5,4},Mutation{124,5,4}
    };
    for(const auto& m:cases){
        auto x=good;
        for(unsigned i=0;i<m.size;++i)x[m.off+i]=static_cast<std::byte>((m.value>>(8u*i))&255u);
        CHECK(d::inspect_crash_dump(x)!=S::elf32_riscv_structure_only);++denials;
    }
    auto x=good;x.push_back(std::byte{});CHECK(d::inspect_crash_dump(x)==S::unsupported);++denials;
    x.assign(b::geometry+1,std::byte{});CHECK(d::inspect_crash_dump(x)==S::too_large);++denials;
    return denials;
}
// Exact boundary fixtures are separate from the small mutation fixture.
void fixture_put(std::vector<std::byte>& x,std::size_t at,std::uint32_t v,unsigned n=4){
    CHECK(n<=4&&at<=x.size()&&n<=x.size()-at);
    for(unsigned i=0;i<n;++i)x[at+i]=static_cast<std::byte>((v>>(8u*i))&255u);
}
std::vector<std::byte> bounded_core(std::size_t loads,std::size_t notes1,std::size_t notes2=0){
    const auto count=loads+(notes2?2u:1u);
    const auto header_end=52u+32u*count;
    std::vector<std::byte> x(header_end+4u*loads+20u*(notes1+notes2));
    const auto small=core_fixture();
    std::copy_n(small.begin(),52,x.begin());
    fixture_put(x,44,static_cast<std::uint32_t>(count),2);
    std::size_t at=52,off=header_end;
    for(std::size_t i=0;i<loads;++i,at+=32,off+=4){
        fixture_put(x,at,1);fixture_put(x,at+4,static_cast<std::uint32_t>(off));
        fixture_put(x,at+8,0x3fc80000u+static_cast<std::uint32_t>(4u*i));
        fixture_put(x,at+16,4);fixture_put(x,at+20,4);fixture_put(x,at+28,4);
    }
    for(const auto n:{notes1,notes2}){
        if(n==0)continue;
        fixture_put(x,at,4);fixture_put(x,at+4,static_cast<std::uint32_t>(off));
        fixture_put(x,at+16,static_cast<std::uint32_t>(20u*n));fixture_put(x,at+28,4);
        for(std::size_t i=0;i<n;++i,off+=20){
            fixture_put(x,off,4);fixture_put(x,off+4,4);fixture_put(x,off+8,1);
            fixture_put(x,off+12,0x00545354);fixture_put(x,off+16,1);
        }
        at+=32;
    }
    CHECK(at==header_end&&off==x.size());
    return x;
}
void dump_boundary_checks(){
    using S=d::DumpStatus;
    static_assert(d::dump_segment_cap==128&&d::dump_note_cap==4096&&b::geometry==4194304);
    unsigned positives=0,denials=0;
    const auto accept=[&](const std::vector<std::byte>& x){
        CHECK(d::inspect_crash_dump(x)==S::elf32_riscv_structure_only);++positives;
    };
    const auto reject=[&](const std::vector<std::byte>& x,S expected){
        CHECK(d::inspect_crash_dump(x)==expected);++denials;
    };
    accept(bounded_core(126,1)); // 127 headers
    accept(bounded_core(127,1)); // 128 headers
    reject(bounded_core(128,1),S::unsupported); // otherwise well-formed 129
    accept(bounded_core(1,4095));
    accept(bounded_core(1,4096));
    reject(bounded_core(1,4097),S::unsupported);
    accept(bounded_core(1,2048,2048)); // total across separate PT_NOTE headers
    reject(bounded_core(1,2048,2049),S::unsupported);
    auto max=core_fixture();
    const auto original=max;
    max.resize(b::geometry);
    const auto note_off=b::geometry-20u;
    const auto load_len=note_off-116u;
    fixture_put(max,68,load_len);fixture_put(max,72,load_len);fixture_put(max,88,note_off);
    std::copy_n(original.begin()+120,20,max.end()-20);
    accept(max);
    max.push_back(std::byte{});reject(max,S::too_large);
    auto padded=core_fixture();
    fixture_put(padded,120,1);fixture_put(padded,124,3);
    accept(padded); // valid four-byte rounding for both fields
    padded.pop_back();fixture_put(padded,100,19);
    reject(padded,S::malformed); // descriptor exists but final alignment byte does not
    auto reversed=core_fixture();
    std::swap_ranges(reversed.begin()+52,reversed.begin()+84,reversed.begin()+84);
    accept(reversed); // program header order must not change structural result
    CHECK(positives==8&&denials==5);
    std::cout<<"F044_BOUNDARY_PASS positive="<<positives<<" denials="<<denials<<"\n";
}
// Reference format numbers verified against ESP-IDF v5.3.5; oracle CRC values
// independently generated with Python stdlib zlib.crc32, no vendor data.
void dump_envelope_checks(const c::CancellationToken& token){
    using S=d::DumpStatus;
    std::vector<std::byte> good(196);
    fixture_put(good,0,196);fixture_put(good,4,0x00050102u);fixture_put(good,20,101);
    const auto elf=core_fixture();
    std::copy(elf.begin(),elf.end(),good.begin()+24);
    fixture_put(good,192,0x3b858dc9u);
    unsigned positives=0,denials=0;
    const auto accept=[&](const std::vector<std::byte>& x){
        CHECK(d::inspect_esp_idf_v535_crc32_dump(x,token)==S::esp_idf_crc32_structure_only);++positives;
    };
    const auto reject=[&](std::span<const std::byte> x,S expected){
        CHECK(d::inspect_esp_idf_v535_crc32_dump(x,token)==expected);++denials;
    };
    accept(good);
    auto partition=good;partition.resize(4096,std::byte{0xff});accept(partition);
    partition[200]=std::byte{0x55};accept(partition); // tail is outside declared image
    reject({},S::empty);
    for(std::size_t n=1;n<good.size();++n){
        const auto expected=S::malformed;
        reject(std::span(good).first(n),expected);
    }
    auto corrupt=good;corrupt[160]^=std::byte{1};reject(corrupt,S::checksum_mismatch);
    corrupt=good;corrupt[195]^=std::byte{1};reject(corrupt,S::checksum_mismatch);
    corrupt=good;fixture_put(corrupt,4,0x00050103u);reject(corrupt,S::unsupported);
    corrupt=good;fixture_put(corrupt,4,0x00000102u);reject(corrupt,S::unsupported);
    corrupt=good;fixture_put(corrupt,0,195);reject(corrupt,S::malformed);
    corrupt=good;fixture_put(corrupt,0,0xffffffffu);reject(corrupt,S::malformed);
    // Recomputed CRCs prove invalid geometry cannot be rescued by a valid checksum.
    corrupt=good;corrupt[191]=std::byte{1};fixture_put(corrupt,192,0x4c82bd5fu);reject(corrupt,S::malformed);
    corrupt=good;corrupt[42]=std::byte{94};fixture_put(corrupt,192,0x65cdd4b1u);reject(corrupt,S::unsupported);
    corrupt=good;corrupt[144]=std::byte{255};fixture_put(corrupt,192,0x482a9e11u);reject(corrupt,S::malformed);
    corrupt=good;corrupt[8]=std::byte{1};fixture_put(corrupt,192,0xce61014cu);reject(corrupt,S::malformed);
    corrupt=good;corrupt[24]=std::byte{};fixture_put(corrupt,192,0xd3fe4825u);reject(corrupt,S::unsupported);
    partition.resize(b::geometry+1);reject(partition,S::too_large);
    auto cancellation=c::CancellationSource::create();CHECK(cancellation&&cancellation->request_cancel());
    CHECK(d::inspect_esp_idf_v535_crc32_dump(good,cancellation->token())==S::cancelled);++denials;
    CHECK(positives==3&&denials==209);
    std::cout<<"F044_ESP_IDF_CRC32_PASS positive="<<positives<<" denials="<<denials<<"\n";
}
// Fixed independent Python hashlib.sha256 oracles; never self-sign using the
// implementation under test. Synthetic data only; no vendor dump bytes.
std::array<std::byte,32> digest_fixture(std::string_view s){
    CHECK(s.size()==64);
    const auto nibble=[](char ch)->unsigned{
        CHECK((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f'));
        return static_cast<unsigned>(ch<='9'?ch-'0':ch-'a'+10);
    };
    std::array<std::byte,32> out{};
    for(std::size_t i=0;i<out.size();++i)out[i]=static_cast<std::byte>((nibble(s[2*i])<<4)|nibble(s[2*i+1]));
    return out;
}
void dump_sha256_checks(const c::CancellationToken& token){
    using S=d::DumpStatus;
    const auto set_digest=[](std::vector<std::byte>& x,std::string_view hex){
        const auto value=digest_fixture(hex);
        std::copy(value.begin(),value.end(),x.begin()+192);
    };
    std::vector<std::byte> good(224);
    fixture_put(good,0,224);fixture_put(good,4,0x00050103u);fixture_put(good,20,101);
    const auto elf=core_fixture();
    std::copy(elf.begin(),elf.end(),good.begin()+24);
    set_digest(good,"b50dfba2b24937e25ba84b228bf193c91d5a56cf14a67087364dec5c7b2cb122");
    unsigned positives=0,denials=0;
    const auto accept=[&](const std::vector<std::byte>& x){
        CHECK(d::inspect_esp_idf_v535_sha256_dump(x,token)==S::esp_idf_sha256_structure_only);++positives;
    };
    const auto reject=[&](std::span<const std::byte> x,S expected){
        CHECK(d::inspect_esp_idf_v535_sha256_dump(x,token)==expected);++denials;
    };
    accept(good);
    auto partition=good;partition.resize(4096,std::byte{0xff});accept(partition);
    partition[250]=std::byte{0x55};accept(partition);
    reject({},S::empty);
    for(std::size_t n=1;n<good.size();++n)reject(std::span(good).first(n),S::malformed);
    auto corrupt=good;corrupt[160]^=std::byte{1};reject(corrupt,S::checksum_mismatch);
    for(std::size_t i=192;i<224;++i){
        corrupt=good;corrupt[i]^=std::byte{1};reject(corrupt,S::checksum_mismatch);
    }
    corrupt=good;fixture_put(corrupt,4,0x00050102u);reject(corrupt,S::unsupported);
    corrupt=good;fixture_put(corrupt,4,0x00000103u);reject(corrupt,S::unsupported);
    corrupt=good;fixture_put(corrupt,0,223);reject(corrupt,S::malformed);
    corrupt=good;fixture_put(corrupt,0,0xffffffffu);reject(corrupt,S::malformed);
    corrupt=good;corrupt[191]=std::byte{1};set_digest(corrupt,"f5b6a647de3600024c1ce852e373276b82fad0e6a23920c94eb41ee8acdd454a");reject(corrupt,S::malformed);
    corrupt=good;corrupt[42]=std::byte{94};set_digest(corrupt,"b49821b187eda9ab5b603446b5a75578287b5ab4a5f5f4134f949cd179bf0e28");reject(corrupt,S::unsupported);
    corrupt=good;corrupt[144]=std::byte{255};set_digest(corrupt,"1c8c12d65e7cc4106d3921b195e43c29892d6b392a51565297bd1fcfd766b915");reject(corrupt,S::malformed);
    corrupt=good;corrupt[8]=std::byte{1};set_digest(corrupt,"0908fb282c0c2526fe9f87a3b394567706635828efbc7b324158e2f8ff2214b4");reject(corrupt,S::malformed);
    corrupt=good;corrupt[24]=std::byte{};set_digest(corrupt,"e9a6339c12fe21b2a42df75abc3d446454cb8df52ea6ccaecbc7a0f70a097213");reject(corrupt,S::unsupported);
    partition.resize(b::geometry+1);reject(partition,S::too_large);
    auto cancellation=c::CancellationSource::create();CHECK(cancellation&&cancellation->request_cancel());
    CHECK(d::inspect_esp_idf_v535_sha256_dump(good,cancellation->token())==S::cancelled);++denials;
    CHECK(d::inspect_esp_idf_v535_crc32_dump(good,token)==S::unsupported);++denials;
    CHECK(positives==3&&denials==269);
    const auto sample=b::fingerprint_sample(bytes("abc"),token);
    CHECK(sample&&*sample==digest_fixture("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const auto empty=b::fingerprint_sample({},token);CHECK(!empty&&empty.error()==b::Error::invalid);
    const auto large=b::fingerprint_sample(partition,token);CHECK(!large&&large.error()==b::Error::invalid);
    const auto stopped=b::fingerprint_sample(bytes("abc"),cancellation->token());CHECK(!stopped&&stopped.error()==b::Error::cancelled);
    std::cout<<"F044_ESP_IDF_SHA256_PASS positive="<<positives<<" denials="<<denials<<" sample_contract=4\n";
}
// Largest aligned declared images for each explicit flash envelope.
// Independent Python zlib.crc32/hashlib.sha256 oracles over synthetic bytes.
void dump_max_envelope_checks(const c::CancellationToken& token){
    using S=d::DumpStatus;
    constexpr auto covered=b::geometry-32u;
    constexpr auto body=covered-24u,note=body-20u;
    unsigned positive=0,denials=0;
    for(const bool sha:{false,true}){
        const auto trailer=sha?32u:4u;
        const auto total=covered+trailer;
        std::vector<std::byte> image(total);
        fixture_put(image,0,total);fixture_put(image,4,sha?0x00050103u:0x00050102u);
        fixture_put(image,20,101);
        const auto elf=core_fixture();
        std::copy_n(elf.begin(),116,image.begin()+24);
        fixture_put(image,24+68,note-116u);fixture_put(image,24+72,note-116u);
        fixture_put(image,24+88,note);
        std::copy_n(elf.begin()+120,20,image.begin()+24+note);
        image[24+116]=std::byte{0xa5};image[24+note-1]=std::byte{0x5a};
        if(sha){
            const auto hash=digest_fixture("2241a41a092cc933a197cf0823012384926cbf4bdbaea837ec569a6089e491e8");
            std::copy(hash.begin(),hash.end(),image.begin()+covered);
        }else fixture_put(image,covered,0x4f23637bu);
        const auto inspect=[&](std::span<const std::byte> x){
            return sha?d::inspect_esp_idf_v535_sha256_dump(x,token):d::inspect_esp_idf_v535_crc32_dump(x,token);
        };
        const auto expected=sha?S::esp_idf_sha256_structure_only:S::esp_idf_crc32_structure_only;
        CHECK(inspect(image)==expected);++positive;
        CHECK(inspect(std::span(image).first(total-1))==S::malformed);++denials;
        image[24+note-1]^=std::byte{1};
        CHECK(inspect(image)==S::checksum_mismatch);++denials;
        image[24+note-1]^=std::byte{1};
        if(!sha){
            image.resize(b::geometry,std::byte{0xff});
            CHECK(inspect(image)==expected);++positive;
            image.back()=std::byte{0x55};
            CHECK(inspect(image)==expected);++positive;
        }
        image.resize(b::geometry+1);
        CHECK(inspect(image)==S::too_large);++denials;
    }
    CHECK(positive==4&&denials==6);
    std::cout<<"F044_MAX_ENVELOPE_PASS positive="<<positive<<" denials="<<denials<<"\n";
}
void dump_summary_checks(const c::CancellationToken& token){
    using S=d::DumpStatus;using P=d::DumpProfile;
    const auto empty_counts=[](const d::DumpSummary& s){
        return !s.load_segments&&!s.note_segments&&!s.notes&&!s.load_file_bytes&&!s.elf_bytes&&!s.padding_bytes&&!s.declared_bytes;
    };
    const auto elf=core_fixture();
    const auto verify=[&](const d::DumpSummary& s,S expected,std::uint32_t declared,std::uint32_t padding){
        CHECK(s.status==expected&&s.load_segments==1&&s.note_segments==1&&s.notes==1&&
              s.load_file_bytes==4&&s.elf_bytes==140&&s.padding_bytes==padding&&s.declared_bytes==declared);
    };
    verify(d::summarize_crash_dump(elf,P::elf32_riscv,token),S::elf32_riscv_structure_only,140,0);
    auto multi=bounded_core(2,2048,2048);
    const auto m=d::summarize_crash_dump(multi,P::elf32_riscv,token);
    CHECK(m.status==S::elf32_riscv_structure_only&&m.load_segments==2&&m.note_segments==2&&m.notes==4096&&m.load_file_bytes==8&&m.elf_bytes==multi.size()&&m.padding_bytes==0&&m.declared_bytes==multi.size());
    std::vector<std::byte> crc(196);fixture_put(crc,0,196);fixture_put(crc,4,0x00050102u);fixture_put(crc,20,101);
    std::copy(elf.begin(),elf.end(),crc.begin()+24);fixture_put(crc,192,0x3b858dc9u);
    verify(d::summarize_crash_dump(crc,P::esp_idf_v535_crc32,token),S::esp_idf_crc32_structure_only,196,28);
    std::vector<std::byte> sha(224);fixture_put(sha,0,224);fixture_put(sha,4,0x00050103u);fixture_put(sha,20,101);
    std::copy(elf.begin(),elf.end(),sha.begin()+24);
    const auto digest=digest_fixture("b50dfba2b24937e25ba84b228bf193c91d5a56cf14a67087364dec5c7b2cb122");
    std::copy(digest.begin(),digest.end(),sha.begin()+192);
    sha.resize(4096,std::byte{0xff});
    verify(d::summarize_crash_dump(sha,P::esp_idf_v535_sha256,token),S::esp_idf_sha256_structure_only,224,28);
    unsigned denials=0;
    const auto reject=[&](std::span<const std::byte> data,P profile,S expected,const c::CancellationToken& t){
        const auto result=d::summarize_crash_dump(data,profile,t);
        CHECK(result.status==expected&&empty_counts(result));++denials;
    };
    reject({},P::elf32_riscv,S::empty,token);
    reject(elf,static_cast<P>(255),S::unsupported,token);
    reject(elf,P::esp_idf_v535_crc32,S::unsupported,token);
    reject(crc,P::esp_idf_v535_sha256,S::unsupported,token);
    reject(std::span(elf).first(139),P::elf32_riscv,S::malformed,token);
    auto bad=elf;fixture_put(bad,124,0xffffffffu);reject(bad,P::elf32_riscv,S::malformed,token);
    crc[160]^=std::byte{1};reject(crc,P::esp_idf_v535_crc32,S::checksum_mismatch,token);
    sha[192]^=std::byte{1};reject(sha,P::esp_idf_v535_sha256,S::checksum_mismatch,token);
    auto cancelled=c::CancellationSource::create();CHECK(cancelled&&cancelled->request_cancel());
    for(const auto profile:{P::elf32_riscv,P::esp_idf_v535_crc32,P::esp_idf_v535_sha256})
        reject(elf,profile,S::cancelled,cancelled->token());
    reject(elf,P::elf32_riscv,S::cancelled,c::CancellationToken{});
    CHECK(denials==12);
    std::cout<<"F044_SUMMARY_PASS positive=4 denials="<<denials<<" no_raw_payload=1\n";
}
int main(){
    auto cs=c::CancellationSource::create();CHECK(cs);const auto token=cs->token();
    constexpr std::string_view log="ESP-ROM:esp32c3-test\r\nrst:0x1 (POWERON),boot:0xc (SPI_FAST_FLASH_BOOT)\nESP-ROM:esp32c3-test\nESP-ROM:esp32c3-test\nGuru Meditation Error: synthetic\nCore  0 register dump:\npassword=SECRET\n";
    for(std::size_t i=0;i<=log.size();++i){
        d::LogMonitor m(7);CHECK(m.feed(7,bytes(log.substr(0,i)),token)==d::InputStatus::collecting);
        CHECK(m.feed(7,bytes(log.substr(i)),token)==d::InputStatus::collecting);
        const auto r=m.finish(7,token);CHECK(r.status==d::InputStatus::complete&&r.boot_markers==3&&r.reset_markers==1&&r.last_reset_code==1&&r.has_reset_code&&r.panic_markers==1&&r.register_dump_markers==1&&r.unknown_lines==1&&r.malformed_lines==0&&r.repeated_boot_markers());
    }
    {d::LogMonitor m(1);CHECK(m.feed(1,bytes("rst:0x100000000 (x)\nrst:0x (x)\nrst:0x1 (x\n\x1b[0mESP-ROM:esp32c3-test\n"),token)==d::InputStatus::collecting);
    const auto r=m.finish(1,token);CHECK(r.malformed_lines==4&&r.reset_markers==0&&r.boot_markers==0);}
    {d::LogMonitor m(1);std::string s(d::log_line_cap+1,'A');s+='\n';s+="ESP-ROM:esp32c3-test\n";CHECK(m.feed(1,bytes(s),token)==d::InputStatus::collecting);const auto r=m.finish(1,token);CHECK(r.malformed_lines==1&&r.boot_markers==1);}
    {d::LogMonitor m(1);CHECK(m.feed(1,bytes("rst:0x1 (x)"),token)==d::InputStatus::collecting);CHECK(m.finish(1,token).status==d::InputStatus::incomplete&&m.summary().reset_markers==0);}
    {d::LogMonitor m(1);CHECK(m.feed(2,bytes(log),token)==d::InputStatus::stale);CHECK(m.feed(1,bytes(log),token)==d::InputStatus::stale);}
    {d::LogMonitor m(0);CHECK(m.finish(0,token).status==d::InputStatus::stale);}
    {d::LogMonitor m(1);std::array<std::byte,d::log_chunk_cap+1> big{};CHECK(m.feed(1,big,token)==d::InputStatus::limit&&m.summary().bytes==0);}
    {d::LogMonitor m(1);std::array<std::byte,d::log_chunk_cap> block{};block.fill(std::byte{10});
    for(std::size_t i=0;i<d::log_byte_cap/d::log_chunk_cap;++i)CHECK(m.feed(1,block,token)==d::InputStatus::collecting);
    CHECK(m.feed(1,std::span(block).first(1),token)==d::InputStatus::limit&&m.summary().bytes==d::log_byte_cap);}
    {d::LogMonitor m(1);const std::array raw{std::byte{0},std::byte{10}};
    CHECK(m.feed(1,raw,token)==d::InputStatus::collecting);
    CHECK(m.feed(1,bytes("rst:0xffffffff (unknown)\nGuru Meditation Error:\nESP-ROM:esp32c3-\n"),token)==d::InputStatus::collecting);
    const auto r=m.finish(1,token);CHECK(r.malformed_lines==1&&r.has_reset_code&&r.last_reset_code==0xffffffffu&&r.unknown_lines==2&&r.boot_markers==0&&r.panic_markers==0);
    CHECK(m.feed(1,bytes(log),token)==d::InputStatus::complete&&m.summary().lines==4);}
    CHECK(d::inspect_crash_dump({})==d::DumpStatus::empty&&d::inspect_crash_dump(bytes("ELF"))==d::DumpStatus::unsupported);
    const auto dump_denials=dump_checks();
    dump_boundary_checks();
    dump_envelope_checks(token);
    dump_sha256_checks(token);
    dump_max_envelope_checks(token);
    dump_summary_checks(token);
    Source src;Store a,z,y;const std::array ranges{b::Range{0,b::geometry}};
    const auto one=b::capture({src.identity,1,b::Kind::pre_operation_full,ranges},src,a,token);
    const auto two=b::capture({src.identity,2,b::Kind::pre_operation_full,ranges},src,z,token);CHECK(one&&two);
    src.marker=std::byte{2};const auto three=b::capture({src.identity,3,b::Kind::pre_operation_full,ranges},src,y,token);CHECK(three);
    auto r=d::compare_read_samples(*one,a,*two,z,token);CHECK(r&&r->result==d::Consistency::consistent_samples&&r->comparison.changed_bytes==0&&r->comparison.left==r->comparison.right);
    r=d::compare_read_samples(*one,a,*three,y,token);CHECK(r&&r->result==d::Consistency::different_samples&&r->comparison.changed_bytes==1&&r->comparison.changed_sectors==1&&r->comparison.first_difference==0);
    CHECK(!d::compare_read_samples(*one,a,*one,a,token));
    y.data.back()^=std::byte{1};CHECK(!b::compare_full(*one,a,*three,y,token));
    Store selected;const std::array part{b::Range{0,4096}};
    const auto part_receipt=b::capture({src.identity,4,b::Kind::selected,part},src,selected,token);CHECK(part_receipt);
    CHECK(!b::compare_full(*one,a,*part_receipt,selected,token));
    auto x=b::load_full(*one,a,token);CHECK(x);auto changed=std::vector<std::byte>(x->view().begin(),x->view().end());changed.back()^=std::byte{1};changed[4096]^=std::byte{1};changed[4097]^=std::byte{1};
    auto q=c::OwnedBytes::copy_of(changed,b::geometry);CHECK(q);
    const auto offline=b::compare_images(*x,*q,token);CHECK(offline&&offline->changed_bytes==3&&offline->changed_sectors==2&&offline->first_difference==4096&&offline->left!=offline->right);
    auto short_image=c::OwnedBytes::copy_of(std::span(changed).first(4096),b::geometry);CHECK(short_image&&!b::fingerprint(*short_image,token)&&!b::compare_images(*x,*short_image,token));
    CHECK(cs->request_cancel());CHECK(!b::fingerprint(*x,token));d::LogMonitor m(1);CHECK(m.feed(1,bytes(log),token)==d::InputStatus::cancelled);
    std::cout<<"P05_01_READ_ONLY_PASS log_split_cases="<<log.size()+1<<" sample_comparison=1 no_raw_text=1 dump_unsupported=1 dump_structure_positive=1 dump_structure_denials="<<dump_denials<<"\n";
}
