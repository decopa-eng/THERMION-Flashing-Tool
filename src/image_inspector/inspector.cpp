#include <thermion/image/inspector.hpp>
#include <algorithm>

namespace thermion::image {
namespace {
constexpr unsigned u(Bytes b,std::size_t p) noexcept { return std::to_integer<unsigned>(b[p]); }
constexpr std::uint16_t le16(Bytes b,std::size_t p) noexcept {
    return static_cast<std::uint16_t>(u(b,p)|(u(b,p+1)<<8));
}
constexpr std::uint32_t le32(Bytes b,std::size_t p) noexcept {
    return std::uint32_t{u(b,p)}|(std::uint32_t{u(b,p+1)}<<8)|
        (std::uint32_t{u(b,p+2)}<<16)|(std::uint32_t{u(b,p+3)}<<24);
}
constexpr bool fits(Bytes b,std::size_t p,std::size_t n) noexcept {
    return p<=b.size() && n<=b.size()-p;
}
bool all(Bytes b,unsigned value) noexcept {
    return std::all_of(b.begin(),b.end(),[value](std::byte x){return std::to_integer<unsigned>(x)==value;});
}
template<std::size_t N> void field(std::array<std::byte,N>& dst,Bytes b,std::size_t p) noexcept {
    std::copy_n(b.begin()+static_cast<std::ptrdiff_t>(p),N,dst.begin());
}
Result<void> digest(const DigestVerifier& v,Algorithm a,Bytes content,Bytes expected) noexcept {
    switch(v.verify(a,content,expected)){
    case DigestResult::match:return {};
    case DigestResult::mismatch:return std::unexpected(Error::digest_mismatch);
    default:return std::unexpected(Error::digest_unavailable);
    }
}
Window window(std::uint64_t lo,std::uint64_t hi) noexcept {
    if(lo>=0x3c000000 && hi<=0x3c800000)return Window::drom;
    if(lo>=0x42000000 && hi<=0x42800000)return Window::irom;
    if(lo>=0x3fc80000 && hi<=0x3fce0000)return Window::dram;
    if(lo>=0x4037c000 && hi<=0x403e0000)return Window::iram;
    if(lo>=0x50000000 && hi<=0x50002000)return Window::rtc;
    return Window::unknown;
}
bool valid_label(Bytes b) noexcept {
    bool terminated=false;
    if(b.empty()||u(b,0)==0)return false;
    for(auto x:b){
        const auto n=std::to_integer<unsigned>(x);
        if(n==0)terminated=true;
        else if(terminated||n<32||n>126)return false;
    }
    return true;
}
}
Result<ImageMetadata> inspect_image(Bytes b,const DigestVerifier& verifier,const core::CancellationToken& cancel) noexcept {
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    if(b.size()>image_limit)return std::unexpected(Error::limit);
    if(b.size()<24)return std::unexpected(Error::truncated);
    if(u(b,0)!=0xe9)return std::unexpected(Error::magic);
    if(u(b,1)==0||u(b,1)>16)return std::unexpected(Error::malformed);
    if(le16(b,12)!=5)return std::unexpected(Error::unsupported);
    const auto mode=u(b,2),size=u(b,3)>>4,freq=u(b,3)&15u,hash=u(b,23);
    if(mode>3||size>4||(freq!=0&&freq!=1&&freq!=2&&freq!=15)||hash>1)
        return std::unexpected(Error::unsupported);
    ImageMetadata m{};
    m.chip=5;m.entry=le32(b,4);m.min_revision=le16(b,15);m.max_revision=le16(b,17);
    if(m.max_revision!=0 && m.max_revision!=0xffff && m.min_revision>m.max_revision)
        return std::unexpected(Error::malformed);
    m.flash_mode=static_cast<std::uint8_t>(mode);m.flash_size_code=static_cast<std::uint8_t>(size);
    m.flash_freq_code=static_cast<std::uint8_t>(freq);m.segment_count=static_cast<std::uint8_t>(u(b,1));m.file_bytes=b.size();
    std::size_t pos=24;unsigned xor_sum=0xef;
    for(std::size_t i=0;i<m.segment_count;++i){
        if(cancel.cancelled())return std::unexpected(Error::cancelled);
        if(!fits(b,pos,8))return std::unexpected(Error::truncated);
        const auto addr=le32(b,pos),len=le32(b,pos+4);pos+=8;
        if((len&3u)!=0)return std::unexpected(Error::malformed);
        if(!fits(b,pos,len))return std::unexpected(Error::truncated);
        const auto range=core::ByteRange::make(addr,len,0x100000000ULL);
        if(!range)return std::unexpected(Error::bounds);
        const auto data=b.subspan(pos,len);
        // Address zero is padding, not a loaded memory interval; only zero bytes accepted.
        if(addr==0&&!all(data,0))return std::unexpected(Error::malformed);
        if(addr!=0&&len!=0){
            for(std::size_t j=0;j<i;++j){
                const auto& prev=m.segments[j];
                if(prev.address!=0&&prev.size!=0){
                    const auto old=core::ByteRange::make(prev.address,prev.size,0x100000000ULL);
                    if(!old||range->overlaps(*old))return std::unexpected(Error::overlap);
                }
            }
        }
        const auto region=(addr==0||len==0)?Window::unknown:window(addr,range->end());
        m.segments[i]={addr,len,pos,region};m.payload_bytes+=len;
        m.window_bytes[static_cast<std::size_t>(region)]+=len;
        if(i==0&&region==Window::drom&&len>=4&&le32(data,0)==0xabcd5432){
            if(len<256)return std::unexpected(Error::truncated);
            Descriptor d{};d.secure_version=le32(data,4);
            field(d.version,data,16);field(d.project,data,48);field(d.time,data,80);
            field(d.date,data,96);field(d.sdk,data,112);field(d.elf_digest,data,144);m.descriptor=d;
        }
        for(std::size_t k=0;k<data.size();++k){
            if((k&4095u)==0&&cancel.cancelled())return std::unexpected(Error::cancelled);
            xor_sum^=u(data,k);
        }
        pos+=len;
    }
    // Checksum sits at the last byte of a 16-byte block, even if pos is aligned.
    const auto padding=(15u-(pos%16u));
    if(!fits(b,pos,padding+1))return std::unexpected(Error::truncated);
    if(!all(b.subspan(pos,padding),0))return std::unexpected(Error::malformed);
    pos+=padding;
    if(u(b,pos)!=xor_sum)return std::unexpected(Error::checksum);
    ++pos;
    if(hash==1){
        if(!fits(b,pos,32))return std::unexpected(Error::truncated);
        if(cancel.cancelled())return std::unexpected(Error::cancelled);
        const auto ok=digest(verifier,Algorithm::sha256,b.first(pos),b.subspan(pos,32));
        if(!ok)return std::unexpected(ok.error());
        m.appended_sha256_verified=true;pos+=32;
    }
    // Secure signatures and any trailing data are intentionally outside this profile.
    if(pos!=b.size())return std::unexpected(Error::unsupported);
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    m.overhead_bytes=m.file_bytes-m.payload_bytes;return m;
}
Result<PartitionLayout> inspect_partition(Bytes b,std::uint64_t geometry,std::uint64_t reserved_end,
    const DigestVerifier& verifier,const core::CancellationToken& cancel) noexcept {
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    if(b.size()!=partition_bytes)return std::unexpected(b.size()<partition_bytes?Error::truncated:Error::limit);
    if(geometry==0||geometry>0x100000000ULL||reserved_end==0||reserved_end>geometry||
       geometry%4096!=0||reserved_end%4096!=0)return std::unexpected(Error::bounds);
    PartitionLayout m{};m.declared_geometry=geometry;
    for(std::size_t pos=0;pos<b.size();pos+=32){
        if(cancel.cancelled())return std::unexpected(Error::cancelled);
        const auto rec=b.subspan(pos,32);
        if(le16(rec,0)==0xebeb){
            if(m.count==0||!all(rec.subspan(2,14),255)||!all(b.subspan(pos+32),255))
                return std::unexpected(Error::malformed);
            const auto ok=digest(verifier,Algorithm::md5,b.first(pos),rec.subspan(16,16));
            if(!ok)return std::unexpected(ok.error());
            if(cancel.cancelled())return std::unexpected(Error::cancelled);
            m.md5_verified=true;return m;
        }
        if(le16(rec,0)!=0x50aa)return std::unexpected(Error::magic);
        if(m.count>=m.entries.size())return std::unexpected(Error::limit);
        Partition p{};p.type=static_cast<std::uint8_t>(u(rec,2));p.subtype=static_cast<std::uint8_t>(u(rec,3));
        p.offset=le32(rec,4);p.size=le32(rec,8);p.flags=le32(rec,28);field(p.label,rec,12);
        if(!valid_label(rec.subspan(12,16)))return std::unexpected(Error::malformed);
        // Strict supported sector profile; unknown types/flags retained for later policy.
        if(p.offset<reserved_end||p.size==0||p.offset%4096!=0||p.size%4096!=0||
           (p.type==0&&p.offset%65536!=0))return std::unexpected(Error::bounds);
        const auto range=core::ByteRange::make(p.offset,p.size,geometry);
        if(!range)return std::unexpected(Error::bounds);
        for(std::size_t j=0;j<m.count;++j){
            const auto& prev=m.entries[j];const auto old=core::ByteRange::make(prev.offset,prev.size,geometry);
            if(!old||range->overlaps(*old))return std::unexpected(Error::overlap);
            if(prev.label==p.label)return std::unexpected(Error::malformed);
        }
        m.entries[m.count++]=p;m.occupied_bytes+=p.size;
    }
    return std::unexpected(Error::malformed); // No mandatory MD5 marker.
}
}
