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
DumpStatus inspect_crash_dump(std::span<const std::byte> data)noexcept{
    if(data.empty())return DumpStatus::empty;
    if(data.size()>backup::geometry)return DumpStatus::too_large;
    return DumpStatus::unsupported;
}
backup::Result<FlashReadReport> compare_read_samples(const backup::Receipt& a,backup::StoreModel& sa,
    const backup::Receipt& b,backup::StoreModel& sb,const core::CancellationToken& t)noexcept{
    if(a.identity()!=b.identity()||a.kind()!=b.kind()||a.record()==b.record())return std::unexpected(backup::Error::invalid);
    const auto r=backup::compare_full(a,sa,b,sb,t);if(!r)return std::unexpected(r.error());
    return FlashReadReport{r->changed_bytes?Consistency::different_samples:Consistency::consistent_samples,*r};
}
}
