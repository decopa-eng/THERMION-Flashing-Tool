#include <thermion/journal/journal.hpp>
#include <algorithm>
namespace thermion::journal {
namespace {
bool nonzero(const Digest& d)noexcept{return std::any_of(d.begin(),d.end(),[](std::byte x){return x!=std::byte{};});}
bool valid(const Binding& b)noexcept{return b.device&&b.generation&&b.operation&&b.steps&&b.steps<=max_steps&&nonzero(b.plan)&&nonzero(b.backup);}
bool safe(Store& s)noexcept{const auto f=s.facts();return f.local&&f.restricted&&f.exclusive&&f.durable;}
// A full returned count is not proof that the output was populated.
Record complement(const Record& expected)noexcept{
    Record out{};for(std::size_t i=0;i<out.size();++i)out[i]=~expected[i];return out;
}
Result<void> read_confirmed(Store& store,std::size_t offset,Record& first,const core::CancellationToken& token)noexcept{
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(store))return std::unexpected(Error::denied);
    const auto n=store.read(offset,first);
    if(!n||*n!=first.size())return std::unexpected(Error::corrupt);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(store))return std::unexpected(Error::denied);
    auto second=complement(first);
    const auto again=store.read(offset,second);
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(store))return std::unexpected(Error::denied);
    if(!again||*again!=second.size()||second!=first)return std::unexpected(Error::corrupt);
    return {};
}
bool valid_step(const Step& s,std::uint32_t index)noexcept{return s.index==index&&s.length!=0&&s.offset%4096==0&&s.length%4096==0&&core::ByteRange::make(s.offset,s.length,0x400000).has_value()&&nonzero(s.expected);}
void put(Record& r,std::size_t off,std::uint64_t n,unsigned width)noexcept{for(unsigned j=0;j<width;++j)r[off+j]=static_cast<std::byte>((n>>(8*j))&255u);}
std::uint64_t get(const Record& r,std::size_t off,unsigned width)noexcept{std::uint64_t n=0;for(unsigned j=0;j<width;++j)n|=static_cast<std::uint64_t>(std::to_integer<unsigned>(r[off+j]))<<(8*j);return n;}
void copy(Record& r,std::size_t off,const Digest& d)noexcept{std::copy(d.begin(),d.end(),r.begin()+static_cast<std::ptrdiff_t>(off));}
Digest load(const Record& r,std::size_t off)noexcept{Digest d{};std::copy_n(r.begin()+static_cast<std::ptrdiff_t>(off),d.size(),d.begin());return d;}
Result<Record> encode(const Binding& b,Phase p,std::uint32_t seq,const Step& s,const Digest& prev,const core::CancellationToken& token)noexcept{
    Record r{};put(r,0,0x314a4854,4);put(r,4,1,2);put(r,6,static_cast<unsigned>(p),1);
    put(r,8,seq,4);put(r,12,b.steps,4);put(r,16,b.device,8);put(r,24,b.generation,8);put(r,32,b.operation,8);
    copy(r,40,b.plan);copy(r,72,b.backup);copy(r,104,prev);put(r,136,s.index,4);put(r,140,s.offset,4);put(r,144,s.length,4);copy(r,148,s.expected);
    const auto digest=platform::sha256(std::span<const std::byte>(r).first(192),token);
    if(!digest)return std::unexpected(token.cancelled()?Error::cancelled:Error::corrupt);
    copy(r,192,*digest);return r;
}
}
Result<void> Writer::check()noexcept{
    if(retired_)return std::unexpected(Error::retired);
    if(token_.cancelled()){retired_=true;return std::unexpected(Error::cancelled);}
    if(!safe(s_)||!v_.live(b_)||!safe(s_)){retired_=true;return std::unexpected(Error::denied);}
    if(token_.cancelled()){retired_=true;return std::unexpected(Error::cancelled);}
    return {};
}
Result<void> Writer::persist(Phase p,const Step& step)noexcept{
    if(const auto ok=check();!ok)return ok;
    const auto off=static_cast<std::size_t>(sequence_)*record_bytes;
    const auto size=s_.size();
    if(!size||*size!=off||sequence_>=max_records){retired_=true;return std::unexpected(Error::corrupt);}
    if(sequence_!=0){
        Record tail{};
        if(const auto confirmed=read_confirmed(s_,off-record_bytes,tail,token_);!confirmed){retired_=true;return confirmed;}
        const auto digest=platform::sha256(std::span<const std::byte>(tail).first(192),token_);
        if(!digest||*digest!=previous_||load(tail,192)!=previous_){
            retired_=true;return std::unexpected(token_.cancelled()?Error::cancelled:Error::corrupt);
        }
    }
    const auto record=encode(b_,p,sequence_,step,previous_,token_);
    if(!record){retired_=true;return std::unexpected(record.error());}
    if(const auto ok=check();!ok)return ok;
    // Once append is attempted, uncertainty retires the writer; no retry.
    const auto wrote=s_.append(*record);
    if(!wrote||*wrote!=record_bytes||!s_.flush()){retired_=true;return std::unexpected(Error::uncertain);}
    auto actual=complement(*record);const auto got=s_.read(off,actual);const auto end=s_.size();
    if(!got||*got!=record_bytes||actual!=*record||!end||*end!=off+record_bytes||!check()){
        retired_=true;return std::unexpected(Error::uncertain);
    }
    previous_=load(actual,192);++sequence_;return {};
}
Result<std::unique_ptr<Writer>> Writer::create(Binding b,Store& s,const Verifier& v,const core::CancellationToken& t)noexcept{
    if(!valid(b))return std::unexpected(Error::invalid);
    try{
        auto w=std::unique_ptr<Writer>(new Writer(b,s,v,t));
        if(const auto ok=w->check();!ok)return std::unexpected(ok.error());
        if(const auto opened=s.create_new(b.operation);!opened)return std::unexpected(opened.error());
        if(const auto ok=w->persist(Phase::planned,{});!ok)return std::unexpected(ok.error());
        return w;
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
Result<void> Writer::intent(Step s)noexcept{
    if(const auto ok=check();!ok)return ok;
    if(has_intent_||done_>=b_.steps||!valid_step(s,done_)||!v_.planned(b_,s)){retired_=true;return std::unexpected(Error::denied);}
    if(const auto ok=persist(Phase::intent,s);!ok)return ok;
    pending_=s;has_intent_=true;return {};
}
Result<void> Writer::check_pending(const Step& step)noexcept{
    if(const auto ok=check();!ok)return ok;
    if(!has_intent_||pending_!=step||sequence_==0){retired_=true;return std::unexpected(Error::denied);}
    const auto size=s_.size();const auto off=static_cast<std::size_t>(sequence_)*record_bytes;
    if(!size||*size!=off){retired_=true;return std::unexpected(Error::corrupt);}
    Record r{};
    if(const auto confirmed=read_confirmed(s_,off-record_bytes,r,token_);!confirmed){retired_=true;return confirmed;}
    const auto d=platform::sha256(std::span<const std::byte>(r).first(192),token_);
    if(!d||*d!=previous_||load(r,192)!=previous_){
        retired_=true;return std::unexpected(token_.cancelled()?Error::cancelled:Error::corrupt);
    }
    return check();
}
Result<void> Writer::verified(const Digest& d)noexcept{
    if(const auto ok=check();!ok)return ok;
    if(!has_intent_||d!=pending_.expected||!v_.readback(b_,pending_,d)){retired_=true;return std::unexpected(Error::denied);}
    if(const auto ok=persist(Phase::verified,pending_);!ok)return ok;
    has_intent_=false;++done_;return {};
}
Result<void> Writer::complete()noexcept{
    if(const auto ok=check();!ok)return ok;
    if(has_intent_||done_!=b_.steps){retired_=true;return std::unexpected(Error::denied);}
    const auto result=persist(Phase::complete,{});retired_=true;return result;
}
Result<Review> inspect(const Binding& b,Store& s,const core::CancellationToken& t)noexcept{
    if(!valid(b))return std::unexpected(Error::invalid);
    if(t.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(s))return std::unexpected(Error::denied);
    const auto size=s.size();
    if(!size||*size==0||*size%record_bytes||*size/record_bytes>max_records)return std::unexpected(Error::corrupt);
    Digest prev{};Step pending{};Review review{};
    const auto count=*size/record_bytes;
    for(std::size_t i=0;i<count;++i){
        if(t.cancelled())return std::unexpected(Error::cancelled);
        if(!safe(s))return std::unexpected(Error::denied);
        Record r{};
        if(const auto confirmed=read_confirmed(s,i*record_bytes,r,t);!confirmed)return std::unexpected(confirmed.error());
        const auto p=static_cast<Phase>(get(r,6,1));
        const Step step{static_cast<std::uint32_t>(get(r,136,4)),static_cast<std::uint32_t>(get(r,140,4)),static_cast<std::uint32_t>(get(r,144,4)),load(r,148)};
        if(i==0){if(p!=Phase::planned||step!=Step{})return std::unexpected(Error::corrupt);}
        else if(p==Phase::intent){
            if(review.last==Phase::complete||review.pending_intent||review.verified_steps>=b.steps||!valid_step(step,review.verified_steps))return std::unexpected(Error::corrupt);
            pending=step;review.pending_intent=true;
        }else if(p==Phase::verified){
            if(!review.pending_intent||step!=pending)return std::unexpected(Error::corrupt);
            review.pending_intent=false;++review.verified_steps;
        }else if(p==Phase::complete){
            if(review.last==Phase::complete||review.pending_intent||review.verified_steps!=b.steps||step!=Step{})return std::unexpected(Error::corrupt);
        }else return std::unexpected(Error::corrupt);
        const auto expected=encode(b,p,static_cast<std::uint32_t>(i),step,prev,t);
        if(!expected)return std::unexpected(expected.error());
        if(*expected!=r)return std::unexpected(Error::corrupt);
        prev=load(r,192);review.last=p;
    }
    const auto end=s.size();
    if(t.cancelled())return std::unexpected(Error::cancelled);
    if(!safe(s))return std::unexpected(Error::denied);
    if(!end||*end!=*size)return std::unexpected(Error::corrupt);
    return review;
}
}
