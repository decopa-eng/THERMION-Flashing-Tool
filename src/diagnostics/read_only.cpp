#include <thermion/diagnostics/read_only.hpp>
#include <algorithm>
namespace thermion::diagnostics {
namespace {
int hex(char c)noexcept{
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10;
    return -1;
}
}
InputStatus LogMonitor::stop(InputStatus s)noexcept{
    line_.fill(0);used_=0;malformed_=false;report_.status=s;return s;
}
void LogMonitor::line()noexcept{
    ++report_.lines;
    auto s=std::string_view(line_.data(),used_);
    if(s.ends_with('\r'))s.remove_suffix(1);
    // CR permitted only as the final byte of CRLF. No control/escape bytes.
    if(malformed_||s.find('\r')!=std::string_view::npos)++report_.malformed_lines;
    else if(s.starts_with("ESP-ROM:esp32c3-")&&s.size()>std::string_view("ESP-ROM:esp32c3-").size())++report_.boot_markers;
    else if(s.starts_with("rst:0x")){
        std::uint32_t code=0;std::size_t n=6;
        while(n<s.size()&&hex(s[n])>=0&&n<14){code=code*16u+static_cast<unsigned>(hex(s[n]));++n;}
        // Do not infer reset cause from unknown build-specific code/text.
        if(n>6&&n<s.size()&&s[n]==' '&&s.substr(n).starts_with(" (")&&s.find(')',n+2)!=std::string_view::npos){
            ++report_.reset_markers;report_.last_reset_code=code;report_.has_reset_code=true;
        }else ++report_.malformed_lines;
    }else if(s.starts_with("Guru Meditation Error:")&&s.size()>std::string_view("Guru Meditation Error:").size())++report_.panic_markers;
    else if(s=="Core  0 register dump:")++report_.register_dump_markers;
    else ++report_.unknown_lines;
    line_.fill(0);used_=0;malformed_=false;
}
InputStatus LogMonitor::feed(std::uint64_t gen,std::span<const std::byte> data,const core::CancellationToken& token)noexcept{
    if(report_.status!=InputStatus::collecting)return report_.status;
    if(!generation_||gen!=generation_)return stop(InputStatus::stale);
    if(token.cancelled())return stop(InputStatus::cancelled);
    if(data.size()>log_chunk_cap||data.size()>log_byte_cap-report_.bytes)return stop(InputStatus::limit);
    for(auto b:data){
        if(token.cancelled())return stop(InputStatus::cancelled);
        ++report_.bytes;const auto u=std::to_integer<unsigned>(b);
        if(u==10){line();continue;}
        if(u!=13&&(u<32||u>126))malformed_=true;
        if(used_==line_.size())malformed_=true;
        else line_[used_++]=static_cast<char>(u);
    }
    return report_.status;
}
LogSummary LogMonitor::finish(std::uint64_t gen,const core::CancellationToken& t)noexcept{
    if(report_.status!=InputStatus::collecting)return report_;
    if(!generation_||gen!=generation_)(void)stop(InputStatus::stale);
    else if(t.cancelled())(void)stop(InputStatus::cancelled);
    else (void)stop(used_||malformed_?InputStatus::incomplete:InputStatus::complete);
    return report_;
}
namespace {
std::uint32_t little(std::span<const std::byte> data,std::size_t at,unsigned n)noexcept{
    std::uint32_t value=0;
    for(unsigned i=0;i<n;++i)value|=std::to_integer<std::uint32_t>(data[at+i])<<(i*8u);
    return value;
}
DumpStatus inspect_elf(std::span<const std::byte> data,bool flash_padding,
    const core::CancellationToken* token=nullptr,DumpSummary* summary=nullptr)noexcept{
    if(token&&token->cancelled())return DumpStatus::cancelled;
    if(data.empty())return DumpStatus::empty;
    if(data.size()>backup::geometry)return DumpStatus::too_large;
    // Narrow sectionless, little-endian ELF32 ET_CORE / EM_RISCV profile.
    // No flash envelope, symbol resolution, address dereference or payload export.
    if(data.size()<4||data[0]!=std::byte{0x7f}||data[1]!=std::byte{0x45}||
       data[2]!=std::byte{0x4c}||data[3]!=std::byte{0x46})return DumpStatus::unsupported;
    constexpr std::size_t eh=52,ph=32;
    if(data.size()<eh)return DumpStatus::malformed;
    const auto le=[&](std::size_t at,unsigned n)noexcept{return little(data,at,n);};
    if(le(4,1)!=1||le(5,1)!=1||le(6,1)!=1||le(16,2)!=4||le(18,2)!=243||
       le(20,4)!=1)return DumpStatus::unsupported;
    if(le(32,4)!=0||le(48,2)!=0||le(50,2)!=0||
       (le(46,2)!=0&&le(46,2)!=40))return DumpStatus::unsupported;
    const std::size_t table=le(28,4),count=le(44,2);
    if(le(24,4)!=0||le(40,2)!=eh||le(42,2)!=ph||count==0)return DumpStatus::malformed;
    if(count>dump_segment_cap)return DumpStatus::unsupported;
    if(table<eh||table>data.size()||count>(data.size()-table)/ph)return DumpStatus::malformed;
    const auto table_end=table+count*ph;
    struct Range{std::size_t first,last;};
    std::array<Range,dump_segment_cap> ranges{};
    std::uint32_t loads=0,note_segments=0,load_bytes=0;
    std::size_t max_end=table_end,notes=0;
    for(std::size_t i=0;i<count;++i){
        if(token&&token->cancelled())return DumpStatus::cancelled;
        const auto at=table+i*ph;
        const auto type=le(at,4),va=le(at+8,4),mem=le(at+20,4),align=le(at+28,4);
        const std::size_t off=le(at+4,4),len=le(at+16,4);
        if(type!=1&&type!=4)return DumpStatus::unsupported;
        if(len==0||off<table_end||off>data.size()||len>data.size()-off)return DumpStatus::malformed;
        if(align>1&&(align&(align-1u))!=0)return DumpStatus::malformed;
        const auto end=off+len;
        for(std::size_t j=0;j<i;++j)
            if(off<ranges[j].last&&ranges[j].first<end)return DumpStatus::malformed;
        ranges[i]={off,end};max_end=std::max(max_end,end);
        if(type==1){
            if(len>mem||static_cast<std::uint64_t>(va)+mem>0x100000000ULL||
               (align>1&&off%align!=va%align))return DumpStatus::malformed;
            ++loads;load_bytes+=static_cast<std::uint32_t>(len);continue;
        }
        if(off%4!=0)return DumpStatus::malformed;
        std::size_t pos=off;
        while(pos<end){
            if(token&&token->cancelled())return DumpStatus::cancelled;
            if(end-pos<12)return DumpStatus::malformed;
            if(++notes>dump_note_cap)return DumpStatus::unsupported;
            const std::size_t name=le(pos,4),desc=le(pos+4,4);
            pos+=12;
            // Check before rounding: input and segment are at most 4 MiB.
            for(const auto size:{name,desc}){
                if(size>end-pos)return DumpStatus::malformed;
                const auto padded=(size+3u)&~std::size_t{3};
                if(padded>end-pos)return DumpStatus::malformed;
                pos+=padded;
            }
        }
        ++note_segments;
    }
    if(!loads||!note_segments)return DumpStatus::unsupported;
    if(max_end!=data.size()){
        if(!flash_padding)return DumpStatus::unsupported;
        // Only the zero-fill required by the producer's 32-byte cache is allowed.
        const auto padding=data.subspan(max_end);
        if(padding.size()>31||!std::all_of(padding.begin(),padding.end(),[](std::byte v){return v==std::byte{};}))
            return DumpStatus::malformed;
    }
    if(token&&token->cancelled())return DumpStatus::cancelled;
    // All file ranges are nonoverlapping and bounded by 4 MiB; the
    // aggregate load size and counts therefore fit in uint32_t.
    if(summary)*summary={DumpStatus::elf32_riscv_structure_only,loads,note_segments,
        static_cast<std::uint32_t>(notes),load_bytes,static_cast<std::uint32_t>(max_end),
        static_cast<std::uint32_t>(data.size()-max_end),static_cast<std::uint32_t>(data.size())};
    return DumpStatus::elf32_riscv_structure_only;
}
}
DumpStatus inspect_crash_dump(std::span<const std::byte> data)noexcept{
    return inspect_elf(data,false);
}
namespace {
DumpStatus inspect_idf_dump(std::span<const std::byte> data,const core::CancellationToken& token,bool sha,DumpSummary* summary=nullptr)noexcept{
    constexpr std::size_t header=24,cache=32;
    const std::size_t trailer=sha?32u:4u;
    const std::uint32_t version=sha?0x00050103u:0x00050102u;
    if(data.empty())return DumpStatus::empty;
    if(data.size()>backup::geometry)return DumpStatus::too_large;
    if(token.cancelled())return DumpStatus::cancelled;
    if(data.size()<header)return DumpStatus::malformed;
    if(little(data,4,4)!=version)return DumpStatus::unsupported;
    const std::size_t total=little(data,0,4);
    if(total<header+52+trailer||total>data.size()||(total-trailer)%cache!=0||
       little(data,8,4)!=0||little(data,12,4)!=0||little(data,16,4)!=0)return DumpStatus::malformed;
    const auto covered=total-trailer;
    if(sha){
        const auto digest=backup::fingerprint_sample(data.first(covered),token);
        if(token.cancelled())return DumpStatus::cancelled;
        if(!digest)return digest.error()==backup::Error::cancelled?DumpStatus::cancelled:DumpStatus::malformed;
        const auto stored=data.subspan(covered,trailer);
        if(!std::equal(digest->begin(),digest->end(),stored.begin(),stored.end()))return DumpStatus::checksum_mismatch;
    }else{
    // CRC-32/ISO-HDLC, reflected polynomial, init/final XOR all ones.
    // Bounded linear scan; no copy, external decoder or device access.
    std::uint32_t crc=0xffffffffu;
    for(std::size_t i=0;i<covered;++i){
        if(i%4096u==0&&token.cancelled())return DumpStatus::cancelled;
        crc^=std::to_integer<std::uint32_t>(data[i]);
        for(unsigned bit=0;bit<8;++bit)crc=(crc>>1)^((crc&1u)?0xedb88320u:0u);
    }
    if(token.cancelled())return DumpStatus::cancelled;
    if((crc^0xffffffffu)!=little(data,covered,4))return DumpStatus::checksum_mismatch;
    }
    DumpSummary local{};
    const auto status=inspect_elf(data.subspan(header,covered-header),true,&token,&local);
    if(token.cancelled())return DumpStatus::cancelled;
    if(status!=DumpStatus::elf32_riscv_structure_only)return status;
    local.status=sha?DumpStatus::esp_idf_sha256_structure_only:DumpStatus::esp_idf_crc32_structure_only;
    local.declared_bytes=static_cast<std::uint32_t>(total);
    if(summary)*summary=local;
    return local.status;
}
}
DumpStatus inspect_esp_idf_v535_crc32_dump(std::span<const std::byte> data,const core::CancellationToken& token)noexcept{
    return inspect_idf_dump(data,token,false);
}
DumpStatus inspect_esp_idf_v535_sha256_dump(std::span<const std::byte> data,const core::CancellationToken& token)noexcept{
    return inspect_idf_dump(data,token,true);
}
DumpSummary summarize_crash_dump(std::span<const std::byte> data,DumpProfile profile,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return {DumpStatus::cancelled};
    DumpSummary out{};
    DumpStatus status=DumpStatus::unsupported;
    switch(profile){
    case DumpProfile::elf32_riscv:status=inspect_elf(data,false,&token,&out);break;
    case DumpProfile::esp_idf_v535_crc32:status=inspect_idf_dump(data,token,false,&out);break;
    case DumpProfile::esp_idf_v535_sha256:status=inspect_idf_dump(data,token,true,&out);break;
    default:break;
    }
    if(token.cancelled())return {DumpStatus::cancelled};
    if(status!=DumpStatus::elf32_riscv_structure_only&&status!=DumpStatus::esp_idf_crc32_structure_only&&
       status!=DumpStatus::esp_idf_sha256_structure_only)return {status};
    return out;
}
backup::Result<FlashReadReport> compare_read_samples(const backup::Receipt& a,backup::StoreModel& sa,
    const backup::Receipt& b,backup::StoreModel& sb,const core::CancellationToken& t)noexcept{
    if(a.identity()!=b.identity()||a.kind()!=b.kind()||a.record()==b.record())return std::unexpected(backup::Error::invalid);
    const auto r=backup::compare_full(a,sa,b,sb,t);if(!r)return std::unexpected(r.error());
    return FlashReadReport{r->changed_bytes?Consistency::different_samples:Consistency::consistent_samples,*r};
}
}
