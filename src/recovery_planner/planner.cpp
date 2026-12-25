#include <thermion/planner/planner.hpp>
#include <algorithm>
#include <utility>

namespace thermion::planner {
namespace {
constexpr bool selected(Variant v,Role r) noexcept {
    switch(v){
    case Variant::factory:return true;
    case Variant::bootloader_repair:return r==Role::bootloader;
    case Variant::partition_repair:return r==Role::partition;
    case Variant::nvs_reset:return r==Role::nvs;
    case Variant::ota_recovery:return r==Role::application||r==Role::ota_metadata;
    case Variant::application_repair:return r==Role::application;
    default:return false;
    }
}
constexpr Phase phase(Role r) noexcept {
    if(r==Role::ota_metadata)return Phase::boot_selection;
    if(r==Role::bootloader||r==Role::partition)return Phase::structural;
    return Phase::data;
}
constexpr std::size_t packed_offset(Role r) noexcept {
    std::size_t n=0;
    for(const auto& s:catalog){if(s.role==r)return n;n+=s.bytes;}
    return n;
}
constexpr bool yes(policy::Observation x) noexcept {return x==policy::Observation::yes;}
bool canonical(const image::PartitionLayout& p) noexcept {
    struct Entry{std::uint8_t type,sub;std::uint32_t off,len;const char* name;};
    constexpr std::array<Entry,6> expected{{
        {1,2,0x9000,0x5000,"nvs"},{1,0,0xe000,0x2000,"otadata"},
        {0,16,0x10000,0x1e0000,"app0"},{0,17,0x1f0000,0x1e0000,"app1"},
        {1,130,0x3d0000,0x2f000,"spiffs"},{1,3,0x3ff000,0x1000,"coredump"}
    }};
    if(!p.md5_verified||p.declared_geometry!=geometry||p.count!=expected.size())return false;
    for(std::size_t i=0;i<expected.size();++i){
        const auto& e=expected[i];const auto& a=p.entries[i];
        if(a.type!=e.type||a.subtype!=e.sub||a.offset!=e.off||a.size!=e.len||a.flags!=0)return false;
        std::size_t k=0;
        for(;e.name[k]!='\0';++k)
            if(a.label[k]!=static_cast<std::byte>(static_cast<unsigned char>(e.name[k])))return false;
        for(;k<a.label.size();++k)if(a.label[k]!=std::byte{0})return false;
    }
    return true;
}
bool erased(image::Bytes b) noexcept {
    return std::all_of(b.begin(),b.end(),[](std::byte x){return x==std::byte{255};});
}
}
Plan::Plan(core::OwnedBytes&& s,core::OwnedBytes&& p,Variant v) noexcept:
    snapshot_(std::move(s)),payload_(std::move(p)),variant_(v){}
Plan::Plan(Plan&& other) noexcept:
    snapshot_(std::move(other.snapshot_)),payload_(std::move(other.payload_)),variant_(other.variant_),
    blocks_(other.blocks_),summary_(other.summary_),active_(std::exchange(other.active_,false)){}
bool Plan::valid() const noexcept{return active_&&snapshot_.view().size()==geometry&&payload_.view().size()==payload_bytes;}
Summary Plan::summary() const noexcept{return valid()?summary_:Summary{};}
std::span<const Block> Plan::blocks() const & noexcept {
    return valid()?std::span<const Block>(blocks_).first(summary_.blocks):std::span<const Block>{};
}
Result<void> Plan::before(std::uint32_t offset,std::span<std::byte> out) const noexcept {
    if(!valid())return std::unexpected(Error::incomplete);
    if(out.size()>65536||!core::ByteRange::make(offset,out.size(),geometry))return std::unexpected(Error::invalid_range);
    if(!out.empty())std::copy_n(snapshot_.view().begin()+offset,out.size(),out.begin());
    return {};
}
Result<void> Plan::expected_after(std::uint32_t offset,std::span<std::byte> out) const noexcept {
    const auto copied=before(offset,out);if(!copied)return copied;
    const auto end=static_cast<std::uint64_t>(offset)+out.size();
    for(const auto& s:catalog){
        if(!selected(variant_,s.role))continue;
        const auto lo=std::max<std::uint64_t>(offset,s.offset);
        const auto hi=std::min<std::uint64_t>(end,static_cast<std::uint64_t>(s.offset)+s.bytes);
        if(lo>=hi)continue;
        const auto src=packed_offset(s.role)+static_cast<std::size_t>(lo-s.offset);
        std::copy_n(payload_.view().begin()+static_cast<std::ptrdiff_t>(src),
            static_cast<std::size_t>(hi-lo),out.begin()+static_cast<std::ptrdiff_t>(lo-offset));
    }
    return {};
}
Result<Plan> make_plan(core::OwnedBytes snapshot,core::OwnedBytes payload,Variant variant,
    const policy::PlanningFacts& f,bool allow_invalid_current_layout,
    const image::DigestVerifier& verifier,const core::CancellationToken& cancel) noexcept {
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    if(snapshot.view().size()!=geometry||payload.view().size()!=payload_bytes||
       !yes(f.catalog_match)||!yes(f.complete_snapshot))return std::unexpected(Error::incomplete);
    if(variant!=Variant::factory&&variant!=Variant::bootloader_repair&&variant!=Variant::partition_repair&&
       variant!=Variant::nvs_reset&&variant!=Variant::ota_recovery&&variant!=Variant::application_repair)
        return std::unexpected(Error::unsupported);
    const auto block=f.erase_bytes;
    if(!yes(f.fixed_erase_footprint)||!yes(f.full_block_rewrite)||!yes(f.full_readback)||
       block<sector||block>65536||(block&(block-1))!=0||geometry%block!=0)
        return std::unexpected(Error::erase_footprint);
    const auto desired=payload.view();
    const auto partition=desired.subspan(packed_offset(Role::partition),catalog[1].bytes);
    const auto target=image::inspect_partition(partition,geometry,0x9000,verifier,cancel);
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    if(!target||!canonical(*target))return std::unexpected(Error::layout_unverified);
    const auto current=image::inspect_partition(snapshot.view().subspan(0x8000,3072),geometry,0x9000,verifier,cancel);
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    if(current&&!canonical(*current))return std::unexpected(Error::layout_mismatch);
    if(!current&&(current.error()==image::Error::digest_unavailable||
       current.error()==image::Error::cancelled||
       !allow_invalid_current_layout||(variant!=Variant::factory&&variant!=Variant::partition_repair)))
        return std::unexpected(Error::layout_unverified);
    if(!erased(desired.subspan(packed_offset(Role::nvs),catalog[2].bytes))||
       !erased(desired.subspan(packed_offset(Role::ota_metadata),catalog[3].bytes)))
        return std::unexpected(Error::malformed_payload);
    Plan plan(std::move(snapshot),std::move(payload),variant);
    auto& sum=plan.summary_;sum.current_layout_invalid=!current;
    sum.retained_ota1_risk=true; // Always outside this profile; no boot inference.
    sum.nvs_selected=selected(variant,Role::nvs);sum.ota_selected=selected(variant,Role::ota_metadata);
    for(const auto& s:catalog){
        if(!selected(variant,s.role))continue;
        sum.selected_bytes+=s.bytes;
        const auto end=static_cast<std::uint64_t>(s.offset)+s.bytes;
        const auto begin_block=core::align_down(s.offset,block);
        const auto end_block=core::align_up(static_cast<std::uint32_t>(end),block);
        if(!begin_block||!end_block)return std::unexpected(Error::erase_footprint);
        const auto packed=packed_offset(s.role);
        const auto old_bytes=plan.snapshot_.view(),new_bytes=plan.payload_.view();
        for(auto off=*begin_block;off<*end_block;off+=block){
            if(cancel.cancelled())return std::unexpected(Error::cancelled);
            const auto lo=std::max<std::uint64_t>(off,s.offset);
            const auto hi=std::min<std::uint64_t>(static_cast<std::uint64_t>(off)+block,end);
            std::uint32_t diff=0;
            for(auto addr=lo;addr<hi;++addr){
                if((addr&4095u)==0&&cancel.cancelled())return std::unexpected(Error::cancelled);
                const auto at=static_cast<std::size_t>(addr);
                if(old_bytes[at]!=new_bytes[packed+at-s.offset])++diff;
            }
            if(diff==0)continue;
            // Reject a block crossing this role's qualified semantic region, even
            // if other bytes happen to be equal. Never merge structural phases.
            if(off<s.offset||static_cast<std::uint64_t>(off)+block>s.region_end||sum.blocks>=plan.blocks_.size())
                return std::unexpected(Error::erase_footprint);
            const auto retained=block-static_cast<std::uint32_t>(hi-lo);
            plan.blocks_[sum.blocks++]={off,block,s.role,phase(s.role),diff,retained};
            sum.changed_bytes+=diff;sum.erase_bytes+=block;sum.retained_in_erase+=retained;
            if(s.role==Role::nvs)sum.nvs_changes=true;
        }
    }
    // Deterministic logical review order, NOT an admitted physical write sequence.
    std::sort(plan.blocks_.begin(),plan.blocks_.begin()+static_cast<std::ptrdiff_t>(sum.blocks),
        [](const Block& x,const Block& y){return x.phase==y.phase?x.offset<y.offset:x.phase<y.phase;});
    if(cancel.cancelled())return std::unexpected(Error::cancelled);
    return plan;
}
}
