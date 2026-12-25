#include <thermion/image/inspector.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <vector>
using namespace thermion::image;
#define CHECK(x) do { if(!(x)){std::cerr<<"FAIL line "<<__LINE__<<": "<<#x<<'\n';std::abort();} }while(false)
using Buffer=std::vector<std::byte>;
void put(Buffer& b,std::size_t p,std::uint32_t x,unsigned n=4){for(unsigned k=0;k<n;++k)b[p+k]=static_cast<std::byte>((x>>(8*k))&255u);}
void ascii(Buffer& b,std::size_t p,std::string_view s){for(char c:s)b[p++]=static_cast<std::byte>(static_cast<unsigned char>(c));}
Buffer hex(std::string_view s){Buffer b;auto digit=[](char c){return c<='9'?c-'0':c-'a'+10;};for(std::size_t i=0;i<s.size();i+=2)b.push_back(static_cast<std::byte>(digit(s[i])*16+digit(s[i+1])));return b;}
void footer(Buffer& b){unsigned x=0xef;std::size_t p=24;for(unsigned i=0;i<std::to_integer<unsigned>(b[1]);++i){unsigned n=0;for(unsigned k=0;k<4;++k)n|=std::to_integer<unsigned>(b[p+4+k])<<(8*k);p+=8;for(unsigned k=0;k<n;++k)x^=std::to_integer<unsigned>(b[p+k]);p+=n;}b.resize(p+(15-p%16)+1);b.back()=static_cast<std::byte>(x);}
Buffer make_image(){
    Buffer b(304);b[0]=std::byte{0xe9};b[1]=std::byte{2};b[2]=std::byte{2};b[3]=std::byte{0x2f};
    put(b,4,0x42000020);b[8]=std::byte{0xee};put(b,12,5,2);put(b,15,3,2);put(b,17,199,2);b[23]=std::byte{1};
    put(b,24,0x3c000020);put(b,28,256);put(b,32,0xabcd5432);put(b,36,7);
    ascii(b,48,"1.0");ascii(b,80,"test");ascii(b,144,"5.1.4");
    put(b,288,0x42000020);put(b,292,8);for(unsigned i=0;i<8;++i)b[296+i]=static_cast<std::byte>(i+1);
    footer(b);return b;
}
Buffer make_partition(){
    Buffer b(partition_bytes,std::byte{255});std::fill_n(b.begin(),64,std::byte{0});
    put(b,0,0x50aa,2);b[2]=std::byte{1};b[3]=std::byte{2};put(b,4,0x9000);put(b,8,0x5000);ascii(b,12,"nvs");
    put(b,32,0x50aa,2);b[35]=std::byte{16};put(b,36,0x10000);put(b,40,0x10000);ascii(b,44,"app0");
    put(b,64,0xebeb,2);return b;
}
bool equal(Bytes a,Bytes b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
// Known-answer oracle: independently generated Python hashlib values. Checks exact
// input domain and digest bytes, NOT a general hash algorithm or production provider.
class Oracle final:public DigestVerifier{
public:
    Buffer image=make_image(),part=make_partition();
    Buffer sha=hex("56ec2a8ef4fe9c1eee92c4a0287c108c4994175ab34c2a62571af8ef5e1159de");
    Buffer md5=hex("f83650321d64a9e1993248679745f9e3");
    bool unavailable=false;
    DigestResult verify(Algorithm a,Bytes input,Bytes expected)const noexcept override{
        if(unavailable)return DigestResult::unavailable;
        const bool ok=a==Algorithm::sha256?equal(input,image)&&equal(expected,sha):equal(input,Bytes(part).first(64))&&equal(expected,md5);
        return ok?DigestResult::match:DigestResult::mismatch;
    }
};
template<class T>void rejected(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
int main(){
    auto source=thermion::core::CancellationSource::create();CHECK(source);auto token=source->token();
    Oracle oracle;auto image=oracle.image;image.insert(image.end(),oracle.sha.begin(),oracle.sha.end());
    auto part=oracle.part;std::copy(oracle.md5.begin(),oracle.md5.end(),part.begin()+80);
    const auto i=inspect_image(image,oracle,token);CHECK(i);
    CHECK(i->chip==5&&i->entry==0x42000020&&i->segment_count==2&&i->min_revision==3&&i->max_revision==199);
    CHECK(i->file_bytes==352&&i->payload_bytes==264&&i->overhead_bytes==88&&i->appended_sha256_verified);
    CHECK(i->window_bytes[static_cast<std::size_t>(Window::drom)]==256&&i->window_bytes[static_cast<std::size_t>(Window::irom)]==8);
    CHECK(i->descriptor&&i->descriptor->secure_version==7&&i->descriptor->version[0]==std::byte{'1'}&&i->descriptor->sdk[0]==std::byte{'5'});
    const auto p=inspect_partition(part,0x400000,0x9000,oracle,token);CHECK(p&&p->count==2&&p->md5_verified&&p->occupied_bytes==0x15000);
    CHECK(p->entries[1].offset==0x10000&&p->entries[1].size==0x10000);
    for(std::size_t n=0;n<image.size();++n)CHECK(!inspect_image(Bytes(image).first(n),oracle,token));
    for(std::size_t n=0;n<part.size();++n)CHECK(!inspect_partition(Bytes(part).first(n),0x400000,0x9000,oracle,token));
    std::cout<<"INSPECT_TRUNCATIONS image=352 partition=3072\n";
    auto im=[&](std::size_t pos,std::uint32_t v,unsigned count,Error e){auto b=image;put(b,pos,v,count);rejected(inspect_image(b,oracle,token),e);};
    im(0,0,1,Error::magic);im(1,17,1,Error::malformed);im(1,0,1,Error::malformed);
    im(12,0,2,Error::unsupported);im(23,2,1,Error::unsupported);im(2,4,1,Error::unsupported);
    im(28,0xfffffffc,4,Error::truncated);im(28,3,4,Error::malformed);
    im(288,0x3c000024,4,Error::overlap);im(288,0xfffffffc,4,Error::bounds);
    im(304,1,1,Error::malformed);im(319,0,1,Error::checksum);
    im(320,0,1,Error::digest_mismatch);im(4,0x42000024,4,Error::digest_mismatch);
    auto tail=image;tail.push_back(std::byte{0});rejected(inspect_image(tail,oracle,token),Error::unsupported);
    auto unsigned_image=oracle.image;unsigned_image[23]=std::byte{0};
    const auto plain=inspect_image(unsigned_image,oracle,token);CHECK(plain&&!plain->appended_sha256_verified);
    // A descriptor magic in an undersized first DROM segment is not a valid descriptor.
    auto short_desc=unsigned_image;
    put(short_desc,28,4); // Build a complete one-segment image with only the magic.
    short_desc[1]=std::byte{1};short_desc.resize(36);footer(short_desc);
    rejected(inspect_image(short_desc,oracle,token),Error::truncated);
    auto unknown=unsigned_image;put(unknown,288,0x60000000);const auto un=inspect_image(unknown,oracle,token);
    CHECK(un&&un->window_bytes[static_cast<std::size_t>(Window::unknown)]==8);
    Buffer large(image_limit+1);rejected(inspect_image(large,oracle,token),Error::limit);
    auto pt=[&](std::size_t pos,std::uint32_t v,unsigned count,Error e){auto b=part;put(b,pos,v,count);rejected(inspect_partition(b,0x400000,0x9000,oracle,token),e);};
    pt(0,0,2,Error::magic);pt(4,0x8000,4,Error::bounds);pt(8,0,4,Error::bounds);
    pt(36,0x9000,4,Error::bounds);pt(36,0x400000,4,Error::bounds);pt(40,0xffffffff,4,Error::bounds);
    pt(8,0x8000,4,Error::overlap);pt(12,0,1,Error::malformed);pt(12,10,1,Error::malformed);
    pt(66,0,1,Error::malformed);pt(96,0,1,Error::malformed);pt(80,0,1,Error::digest_mismatch);
    pt(28,1,4,Error::digest_mismatch);pt(64,0xffff,2,Error::magic);
    auto duplicate=part;std::copy_n(duplicate.begin()+12,16,duplicate.begin()+44);
    rejected(inspect_partition(duplicate,0x400000,0x9000,oracle,token),Error::malformed);
    rejected(inspect_partition(part,0x400001,0x9000,oracle,token),Error::bounds);
    oracle.unavailable=true;rejected(inspect_image(image,oracle,token),Error::digest_unavailable);
    rejected(inspect_partition(part,0x400000,0x9000,oracle,token),Error::digest_unavailable);oracle.unavailable=false;
    // Deterministic byte mutation corpus: every single-bit mutation of the exact
    // digest-bearing fixture must fail, including header and footer bytes.
    for(std::size_t pos=0;pos<image.size();++pos)for(unsigned bit=0;bit<8;++bit){
        auto b=image;b[pos]^=static_cast<std::byte>(1u<<bit);
        // Removing the hash flag leaves trailing bytes, so cannot become plain valid.
        CHECK(!inspect_image(b,oracle,token));
    }
    for(std::size_t pos=0;pos<part.size();++pos)for(unsigned bit=0;bit<8;++bit){
        auto b=part;b[pos]^=static_cast<std::byte>(1u<<bit);CHECK(!inspect_partition(b,0x400000,0x9000,oracle,token));
    }
    std::cout<<"INSPECT_BIT_MUTATIONS image=2816 partition=24576\n";
    class CancelDuringDigest final:public DigestVerifier {
    public:
        explicit CancelDuringDigest(thermion::core::CancellationSource& s):source(s){}
        DigestResult verify(Algorithm,Bytes,Bytes) const noexcept override {
            (void)source.request_cancel();return DigestResult::match;
        }
    private:
        thermion::core::CancellationSource& source;
    };
    auto another=thermion::core::CancellationSource::create();CHECK(another);
    CancelDuringDigest cancel_digest(*another);
    rejected(inspect_image(image,cancel_digest,another->token()),Error::cancelled);
    auto third=thermion::core::CancellationSource::create();CHECK(third);
    CancelDuringDigest cancel_partition(*third);
    rejected(inspect_partition(part,0x400000,0x9000,cancel_partition,third->token()),Error::cancelled);
    CHECK(source->request_cancel());rejected(inspect_image(image,oracle,token),Error::cancelled);
    rejected(inspect_partition(part,0x400000,0x9000,oracle,token),Error::cancelled);
    std::cout<<"P02_02_INSPECTOR_PASS\n";
}
