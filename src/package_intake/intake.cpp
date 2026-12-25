#include "intake_detail.hpp"
#include <algorithm>
#include <charconv>
namespace thermion::package {
namespace {
constexpr std::array<Identity,role_count> catalog{{
    {Role::bootloader,"panda_breath_bootloader_2025_11_28.bin",0,21648,"d4321f3f93aac5205c59d49901d9c6f745481a8f7d05a34a1457e9e8ff4ae29a"},
    {Role::partition,"panda_breath_partition-table_2025_11_28.bin",32768,3072,"44a9e7571711282ceae73a5210ca53483080bab41e0229ad3b0c467e93254a92"},
    {Role::nvs,"panda_breath_nvs_2025_11_28.bin",36864,20480,"1f55ffcddc1fce4d4ab43d09da1f8e58730a19bf3aadd78331c3eaaa8b9b4410"},
    {Role::ota_metadata,"panda_breath_ota_data_2025_11_28.bin",57344,8192,"7d2c7ac4888bfd75cd5f56e8d61f69595121183afc81556c876732fd3782c62f"},
    {Role::application,"panda_breath_2026_03_18.bin",65536,1318176,"dff7b17f1366da40e551246ea4813b050d7d0753bf4688a18e9c0c6db8efd79a"}
}};
constexpr std::array<std::string_view,role_count> names{"bootloader","partition","nvs","ota_metadata","application"};
constexpr std::string_view profile="panda-breath-c3-factory-v1";
consteval bool catalog_valid(){
    std::uint64_t end=0,total=0;
    for(std::size_t j=0;j<catalog.size();++j){const auto& x=catalog[j];
        if(static_cast<std::size_t>(x.role)!=j||x.offset<end||x.length==0||x.sha256.size()!=64)return false;
        end=static_cast<std::uint64_t>(x.offset)+x.length;if(end>0x400000)return false;
        for(char ch:x.sha256)if(!((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')))return false;
        for(std::size_t k=0;k<j;++k)if(x.name==catalog[k].name)return false;
        total+=x.length;
    }
    return total==payload_bytes;
}
static_assert(catalog_valid());
bool eq_line(std::string_view line,const Identity& id)noexcept{
    const auto index=static_cast<std::size_t>(id.role);if(index>=names.size())return false;
    const auto part=[&](std::string_view value){
        if(!line.starts_with(value)||line.size()<=value.size()||line[value.size()]!='|')return false;
        line.remove_prefix(value.size()+1);return true;};
    std::array<char,16> off{},len{};
    auto o=std::to_chars(off.data(),off.data()+off.size(),id.offset);
    auto n=std::to_chars(len.data(),len.data()+len.size(),id.length);
    return part(names[index])&&part(id.name)&&part(std::string_view(off.data(),static_cast<std::size_t>(o.ptr-off.data())))&&
        part(std::string_view(len.data(),static_cast<std::size_t>(n.ptr-len.data())))&&line==id.sha256;
}
std::string_view take_line(std::string_view& s)noexcept{
    const auto n=s.find('\n');if(n==std::string_view::npos)return {};
    const auto line=s.substr(0,n);s.remove_prefix(n+1);return line;
}
bool matches(std::span<const std::byte> in,std::string_view expected,const core::CancellationToken& token)noexcept{
    if(expected.size()!=64)return false;
    const auto hash=platform::sha256(in,token);if(!hash)return false;
    constexpr std::string_view hex="0123456789abcdef";
    for(std::size_t i=0;i<32;++i){const auto x=std::to_integer<unsigned>((*hash)[i]);if(expected[2*i]!=hex[x>>4]||expected[2*i+1]!=hex[x&15])return false;}
    return true;
}
}
Result<std::vector<std::byte>> detail::stage_catalog(std::string_view manifest,std::string_view expected_profile,
    std::span<const Identity,role_count> ids,std::span<const Input> files,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(manifest.empty()||manifest.size()>manifest_cap||take_line(manifest)!="THERMION-PACKAGE-V1"||take_line(manifest)!=expected_profile)return std::unexpected(Error::manifest);
    std::array<bool,role_count> seen{};
    for(std::size_t i=0;i<role_count;++i){
        const auto line=take_line(manifest);bool found=false;
        for(std::size_t j=0;j<role_count;++j)if(eq_line(line,ids[j])){if(seen[j])return std::unexpected(Error::role);seen[j]=true;found=true;break;}
        if(!found)return std::unexpected(Error::manifest);
    }
    if(!manifest.empty())return std::unexpected(Error::manifest);
    if(files.size()!=role_count)return std::unexpected(Error::role);
    std::array<const Input*,role_count> ordered{};std::size_t total=0;
    for(const auto& f:files){bool found=false;
        for(std::size_t j=0;j<role_count;++j)if(f.name==ids[j].name){
            if(ordered[j])return std::unexpected(Error::role);
            if(f.bytes.size()!=ids[j].length)return std::unexpected(Error::length);
            ordered[j]=&f;found=true;break;}
        if(!found)return std::unexpected(Error::name);
    }
    for(const auto& id:ids){const auto n=core::add(total,static_cast<std::size_t>(id.length));if(!n||*n>payload_bytes)return std::unexpected(Error::length);total=*n;}
    try{
        std::vector<std::byte> joined;joined.reserve(total);
        for(const auto* f:ordered){
            if(token.cancelled())return std::unexpected(Error::cancelled);
            if(!f)return std::unexpected(Error::role);
            joined.insert(joined.end(),f->bytes.begin(),f->bytes.end());
        }
        std::size_t pos=0;
        for(const auto& id:ids){
            if(!matches(std::span<const std::byte>(joined).subspan(pos,id.length),id.sha256,token))return std::unexpected(token.cancelled()?Error::cancelled:Error::digest);
            pos+=id.length;
        }
        if(token.cancelled())return std::unexpected(Error::cancelled);
        return joined;
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::length);}
}
std::span<const Identity,role_count> factory_catalog()noexcept{return catalog;}
Result<Staged> stage_factory(std::string_view manifest,std::span<const Input> files,const core::CancellationToken& token)noexcept{
    auto data=detail::stage_catalog(manifest,profile,catalog,files,token);
    if(!data)return std::unexpected(data.error());
    return Staged(std::move(*data));
}
Staged::Staged(Staged&& other)noexcept:data_(std::move(other.data_)),live_(std::exchange(other.live_,false)){}
Result<std::span<const std::byte>> Staged::bytes(Role role)const & noexcept{
    if(!live_)return std::unexpected(Error::moved_from);
    std::size_t offset=0;
    for(const auto& id:catalog){if(id.role==role)return std::span<const std::byte>(data_).subspan(offset,id.length);offset+=id.length;}
    return std::unexpected(Error::role);
}
Result<void> Staged::recheck(const core::CancellationToken& token)const noexcept{
    if(!live_)return std::unexpected(Error::moved_from);
    for(const auto& id:catalog){const auto part=bytes(id.role);if(!part||!matches(*part,id.sha256,token))return std::unexpected(token.cancelled()?Error::cancelled:Error::digest);}
    return {};
}
Result<Staged> stage_capture(const platform::intake::Capture& captured,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(captured.files().size()!=role_count+1)return std::unexpected(Error::role);
    std::array<Input,role_count> files{};std::array<std::array<char,256>,role_count> names_buf{};
    std::string_view manifest;std::size_t n=0;
    for(const auto& f:captured.files()){
        if(token.cancelled())return std::unexpected(Error::cancelled);
        const auto name=f.name();
        if(name==L"manifest.txt"){
            if(!manifest.empty()||f.bytes().empty()||f.bytes().size()>manifest_cap)return std::unexpected(Error::manifest);
            manifest=std::string_view(reinterpret_cast<const char*>(f.bytes().data()),f.bytes().size());continue;
        }
        if(n>=role_count||name.empty()||name.size()>=names_buf[n].size())return std::unexpected(Error::name);
        for(std::size_t i=0;i<name.size();++i){
            if(name[i]<32||name[i]>126)return std::unexpected(Error::name);
            names_buf[n][i]=static_cast<char>(name[i]);
        }
        files[n]={std::string_view(names_buf[n].data(),name.size()),f.bytes()};++n;
    }
    if(n!=role_count||manifest.empty())return std::unexpected(Error::role);
    return stage_factory(manifest,files,token);
}
}
