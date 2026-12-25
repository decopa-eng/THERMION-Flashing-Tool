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
    std::cout<<"P05_01_READ_ONLY_PASS log_split_cases="<<log.size()+1<<" sample_comparison=1 no_raw_text=1 dump_unsupported=1\n";
}
