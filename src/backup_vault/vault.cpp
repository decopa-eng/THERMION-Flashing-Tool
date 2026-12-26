#include <thermion/backup/vault.hpp>
#include <algorithm>
namespace thermion::backup {
namespace {
bool safe(StoreModel& s)noexcept{
    const auto f=s.facts();return f.local&&f.restricted&&f.no_reparse&&f.durable&&f.exclusive;
}
bool valid(const Identity& i)noexcept{
    return i.device&&i.board&&i.provider&&i.generation&&i.operation&&i.capacity==geometry;
}
void put(std::span<std::byte> b,std::size_t offset,std::uint64_t n,unsigned width)noexcept{
    for(unsigned k=0;k<width;++k)b[offset+k]=static_cast<std::byte>((n>>(8*k))&255u);
}
// Complement each expected byte before a confirming read. A successful
// count with an untouched output byte must not pass equality.
void poison(std::span<std::byte> dest,std::span<const std::byte> expected)noexcept{
    for(std::size_t j=0;j<dest.size();++j)dest[j]=~expected[j];
}
struct Cleanup {StoreModel& store;~Cleanup(){store.abandon_staging();}};
Result<void> ready(const Identity& id,Kind kind,ReadModel& src,StoreModel& store,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(store))return std::unexpected(Error::unqualified);
    if(!src.qualified(id,kind))return std::unexpected(Error::stale);
    if(!safe(store))return std::unexpected(Error::unqualified);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    return {};
}
}
Result<Receipt> capture(const Request& r,ReadModel& src,StoreModel& store,const core::CancellationToken& token)noexcept{
    if(!valid(r.identity)||r.record==0||r.ranges.empty()||r.ranges.size()>max_ranges||
       (r.kind!=Kind::pre_operation_full&&r.kind!=Kind::partial_recovery_full&&r.kind!=Kind::selected))
        return std::unexpected(Error::invalid);
    // Snapshot request metadata before calling any adapter.
    const auto identity=r.identity;const auto record=r.record;const auto kind=r.kind;
    const auto count=r.ranges.size();std::array<Range,max_ranges> ranges{};
    std::copy(r.ranges.begin(),r.ranges.end(),ranges.begin());
    std::uint64_t end=0,total=0;
    for(const auto& range:std::span(ranges).first(count)){
        const auto checked=core::ByteRange::make(range.offset,range.length,geometry);
        if(!checked||range.length==0||range.offset<end)return std::unexpected(Error::invalid);
        end=checked->end();total+=range.length;
    }
    if(kind!=Kind::selected&&(count!=1||ranges[0]!=Range{0,geometry}))return std::unexpected(Error::invalid);
    if(total==0||total>geometry)return std::unexpected(Error::invalid);
    const auto size=header_bytes+static_cast<std::size_t>(total);
    if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
    const auto available=store.free_bytes();if(!available)return std::unexpected(available.error());
    if(*available<size)return std::unexpected(Error::no_space);
    try{
        std::vector<std::byte> data(size);
        // Canonical LE fixed header, zero reserved bytes, no raw path or identifiers in CI logs.
        put(data,0,0x31425654,4);put(data,4,1,2);put(data,6,static_cast<unsigned>(kind),1);put(data,7,count,1);
        put(data,8,record,8);put(data,16,identity.device,8);put(data,24,identity.board,8);
        put(data,32,identity.provider,8);put(data,40,identity.generation,8);put(data,48,identity.operation,8);
        put(data,56,identity.capacity,4);put(data,60,total,4);
        for(std::size_t j=0;j<count;++j){put(data,64+j*8,ranges[j].offset,4);put(data,68+j*8,ranges[j].length,4);}
        std::size_t pos=header_bytes;
        for(const auto& range:std::span(ranges).first(count)){
            for(std::uint32_t n=0;n<range.length;){
                if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
                const auto len=std::min(chunk,range.length-n);
                const auto got=src.read(identity,range.offset+n,std::span(data).subspan(pos,len));
                if(!got)return std::unexpected(got.error());
                if(*got!=len)return std::unexpected(Error::io);
                n+=len;pos+=len;
            }
        }
        // Independent second read from the same qualified synthetic source.
        // A storage digest alone cannot detect an inconsistent first read.
        std::array<std::byte,chunk> scratch{};
        pos=header_bytes;
        for(const auto& range:std::span(ranges).first(count)){
            for(std::uint32_t n=0;n<range.length;){
                if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
                const auto len=std::min(chunk,range.length-n);
                poison(std::span(scratch).first(len),std::span<const std::byte>(data).subspan(pos,len));
                const auto got=src.read(identity,range.offset+n,std::span(scratch).first(len));
                if(!got)return std::unexpected(got.error());
                if(*got!=len||!std::equal(scratch.begin(),scratch.begin()+static_cast<std::ptrdiff_t>(len),data.begin()+static_cast<std::ptrdiff_t>(pos)))
                    return std::unexpected(Error::integrity);
                n+=len;pos+=len;
            }
        }
        const auto digest=platform::sha256(data,token);
        if(!digest)return std::unexpected(token.cancelled()?Error::cancelled:Error::integrity);
        if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
        const auto remaining=store.free_bytes();
        if(!remaining)return std::unexpected(remaining.error());
        if(*remaining<size)return std::unexpected(Error::no_space);
        if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
        const auto begun=store.begin(record,size);if(!begun)return std::unexpected(begun.error());
        Cleanup cleanup{store};
        for(std::size_t off=0;off<size;){
            if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
            const auto len=std::min<std::size_t>(chunk,size-off);
            const auto wrote=store.append(std::span<const std::byte>(data).subspan(off,len));
            if(!wrote)return std::unexpected(wrote.error());
            if(*wrote!=len)return std::unexpected(Error::io);
            off+=len;
        }
        if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
        if(const auto sealed=store.seal();!sealed)return std::unexpected(sealed.error());
        const auto staged=store.staged_size();if(!staged||*staged!=size)return std::unexpected(Error::integrity);
        for(std::size_t off=0;off<size;){
            if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
            const auto len=std::min<std::size_t>(chunk,size-off);
            poison(std::span(scratch).first(len),std::span<const std::byte>(data).subspan(off,len));
            const auto got=store.read_staged(off,std::span(scratch).first(len));
            if(!got||*got!=len||!std::equal(scratch.begin(),scratch.begin()+static_cast<std::ptrdiff_t>(len),data.begin()+static_cast<std::ptrdiff_t>(off)))
                return std::unexpected(Error::integrity);
            off+=len;
        }
        if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
        const auto staged_final=store.staged_size();
        if(!staged_final||*staged_final!=size)return std::unexpected(Error::integrity);
        if(const auto ok=ready(identity,kind,src,store,token);!ok)return std::unexpected(ok.error());
        if(!store.publish_new())return std::unexpected(Error::uncertain);
        // Publication succeeded according to adapter; no usable receipt until
        // committed object is reopened and exact bytes checked.
        const auto saved=store.committed_size(record);
        if(!saved||*saved!=size)return std::unexpected(Error::uncertain);
        for(std::size_t off=0;off<size;){
            if(!ready(identity,kind,src,store,token))return std::unexpected(Error::uncertain);
            const auto len=std::min<std::size_t>(chunk,size-off);
            poison(std::span(scratch).first(len),std::span<const std::byte>(data).subspan(off,len));
            const auto got=store.read_committed(record,off,std::span(scratch).first(len));
            if(!got||*got!=len||!std::equal(scratch.begin(),scratch.begin()+static_cast<std::ptrdiff_t>(len),data.begin()+static_cast<std::ptrdiff_t>(off)))
                return std::unexpected(Error::uncertain);
            off+=len;
        }
        const auto saved_final=store.committed_size(record);
        if(!saved_final||*saved_final!=size||!ready(identity,kind,src,store,token))return std::unexpected(Error::uncertain);
        return Receipt(identity,record,kind,size,*digest);
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::allocation);}
}
namespace {
Result<std::vector<std::byte>> load_record(const Receipt& r,StoreModel& store,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(store))return std::unexpected(Error::unqualified);
    if(r.bytes()<=header_bytes||r.bytes()>record_cap)return std::unexpected(Error::invalid);
    const auto size=store.committed_size(r.record());if(!size||*size!=r.bytes())return std::unexpected(Error::integrity);
    try{
        std::vector<std::byte> data(*size);
        std::array<std::byte,chunk> scratch{};
        for(std::size_t off=0;off<*size;){
            if(token.cancelled())return std::unexpected(Error::cancelled);
            if(!safe(store))return std::unexpected(Error::unqualified);
            const auto len=std::min<std::size_t>(chunk,*size-off);
            const auto got=store.read_committed(r.record(),off,std::span(data).subspan(off,len));
            if(!got||*got!=len)return std::unexpected(Error::integrity);
            if(token.cancelled())return std::unexpected(Error::cancelled);
            if(!safe(store))return std::unexpected(Error::unqualified);
            const auto expected=std::span<const std::byte>(data).subspan(off,len);
            const auto confirm=std::span(scratch).first(len);
            poison(confirm,expected);
            const auto again=store.read_committed(r.record(),off,confirm);
            if(!again||*again!=len||!std::equal(confirm.begin(),confirm.end(),expected.begin()))
                return std::unexpected(Error::integrity);
            off+=len;
        }
        const auto digest=platform::sha256(data,token);
        if(token.cancelled())return std::unexpected(Error::cancelled);
        if(!safe(store))return std::unexpected(Error::unqualified);
        const auto final_size=store.committed_size(r.record());
        if(token.cancelled())return std::unexpected(Error::cancelled);
        if(!safe(store))return std::unexpected(Error::unqualified);
        if(!final_size||*final_size!=r.bytes())return std::unexpected(Error::integrity);
        if(!digest||*digest!=r.digest())return std::unexpected(Error::integrity);
        return data;
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    catch(const std::length_error&){return std::unexpected(Error::allocation);}
}
}
Result<void> recheck(const Receipt& r,StoreModel& s,const core::CancellationToken& t)noexcept{
    const auto data=load_record(r,s,t);if(!data)return std::unexpected(data.error());return {};
}
Result<core::OwnedBytes> load_full(const Receipt& r,StoreModel& s,const core::CancellationToken& t)noexcept{
    if(r.bytes()!=record_cap||(r.kind()!=Kind::pre_operation_full&&r.kind()!=Kind::partial_recovery_full))return std::unexpected(Error::invalid);
    const auto data=load_record(r,s,t);if(!data)return std::unexpected(data.error());
    auto copy=core::OwnedBytes::copy_of(std::span<const std::byte>(*data).subspan(header_bytes),geometry);
    if(t.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(s))return std::unexpected(Error::unqualified);
    if(!copy)return std::unexpected(Error::allocation);
    return std::move(*copy);
}
Result<platform::Sha256> fingerprint(const core::OwnedBytes& a,const core::CancellationToken& t)noexcept{
    if(t.cancelled())return std::unexpected(Error::cancelled);
    if(a.view().size()!=geometry)return std::unexpected(Error::invalid);
    const auto h=platform::sha256(a.view(),t);
    if(!h)return std::unexpected(t.cancelled()?Error::cancelled:Error::integrity);
    return *h;
}
Result<platform::Sha256> fingerprint_sample(std::span<const std::byte> data,const core::CancellationToken& t)noexcept{
    if(t.cancelled())return std::unexpected(Error::cancelled);
    if(data.empty()||data.size()>geometry)return std::unexpected(Error::invalid);
    const auto h=platform::sha256(data,t);
    if(t.cancelled())return std::unexpected(Error::cancelled);
    if(!h)return std::unexpected(Error::integrity);
    return *h;
}
Result<Comparison> compare_images(const core::OwnedBytes& a,const core::OwnedBytes& b,const core::CancellationToken& t)noexcept{
    const auto x=fingerprint(a,t);if(!x)return std::unexpected(x.error());
    const auto y=fingerprint(b,t);if(!y)return std::unexpected(y.error());
    Comparison r{*x,*y};const auto old=a.view(),next=b.view();
    for(std::uint32_t off=0;off<geometry;off+=4096){
        if(t.cancelled())return std::unexpected(Error::cancelled);
        bool changed=false;
        for(std::uint32_t n=0;n<4096;++n)if(old[off+n]!=next[off+n]){
            if(r.first_difference==0xffffffffu)r.first_difference=off+n;
            ++r.changed_bytes;changed=true;
        }
        if(changed)++r.changed_sectors;
    }
    if(t.cancelled())return std::unexpected(Error::cancelled);
    return r;
}
Result<Comparison> compare_full(const Receipt& a,StoreModel& sa,const Receipt& b,StoreModel& sb,const core::CancellationToken& t)noexcept{
    if(a.identity().device!=b.identity().device||a.identity().board!=b.identity().board||
       a.identity().capacity!=b.identity().capacity)return std::unexpected(Error::invalid);
    auto x=load_full(a,sa,t);if(!x)return std::unexpected(x.error());
    auto y=load_full(b,sb,t);if(!y)return std::unexpected(y.error());
    return compare_images(*x,*y,t);
}
}
