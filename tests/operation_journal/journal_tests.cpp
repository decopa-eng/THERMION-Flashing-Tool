#include <thermion/journal/journal.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
namespace j=thermion::journal;
namespace c=thermion::core;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const j::Result<T>& r,j::Error e){CHECK(!r&&r.error()==e);}
constexpr j::Digest digest(unsigned x){j::Digest d{};d[0]=static_cast<std::byte>(x);return d;}
constexpr j::Binding binding{1,2,3,2,digest(4),digest(5)};
constexpr j::Step a{0,0,4096,digest(6)},b{1,8192,4096,digest(7)};
enum class Fault{none,append_denied,short_append,flush_denied,readback_corrupt,ack_without_append,cancel_flush,lose_acl};
enum class ReadFault{none,omit_reserved,ack_only};
struct Memory final:j::Store{
    std::vector<std::byte> data;
    j::Facts f{true,true,true,true};
    Fault fault{};
    ReadFault read_fault{};unsigned read_fault_after_flushes{};
    bool exists=false;
    unsigned writes{},flushes{};
    c::CancellationSource* cancel{};
    j::Facts facts()const noexcept override{return f;}
    j::Result<void> create_new(std::uint64_t op)noexcept override{
        if(exists||op!=binding.operation)return std::unexpected(j::Error::denied);
        exists=true;return {};
    }
    j::Result<std::size_t> size()const noexcept override{return data.size();}
    j::Result<std::size_t> append(std::span<const std::byte> r)noexcept override{
        ++writes;
        if(fault==Fault::append_denied)return std::unexpected(j::Error::io);
        if(fault==Fault::ack_without_append)return r.size();
        const auto n=fault==Fault::short_append?r.size()-1:r.size();
        try{data.insert(data.end(),r.begin(),r.begin()+static_cast<std::ptrdiff_t>(n));}
        catch(...){return std::unexpected(j::Error::allocation);}
        return n;
    }
    j::Result<void> flush()noexcept override{
        ++flushes;
        if(fault==Fault::flush_denied)return std::unexpected(j::Error::io);
        if(fault==Fault::readback_corrupt)data.back()^=std::byte{1};
        if(fault==Fault::cancel_flush&&cancel)(void)cancel->request_cancel();
        if(fault==Fault::lose_acl)f.restricted=false;
        return {};
    }
    j::Result<std::size_t> read(std::size_t off,std::span<std::byte> out)noexcept override{
        if(off>data.size()||out.size()>data.size()-off)return std::unexpected(j::Error::io);
        const auto f_active=flushes>=read_fault_after_flushes?read_fault:ReadFault::none;
        if(f_active==ReadFault::ack_only)return out.size();
        for(std::size_t i=0;i<out.size();++i){
            // Byte 180 is reserved zero in every canonical record.
            if(f_active==ReadFault::omit_reserved&&i==180)continue;
            out[i]=data[off+i];
        }
        return out.size();
    }
};
struct Oracle final:j::Verifier{
    bool live_ok=true,read_ok=true,plan_ok=true;
    bool live(const j::Binding& x)const noexcept override{return live_ok&&x==binding;}
    bool planned(const j::Binding&,const j::Step& s)const noexcept override{return plan_ok&&(s==a||s==b);}
    bool readback(const j::Binding&,const j::Step& s,const j::Digest& d)const noexcept override{return read_ok&&s.expected==d;}
};
int main(){
    auto src=c::CancellationSource::create();CHECK(src);auto token=src->token();
    Oracle oracle;Memory store;
    auto w=j::Writer::create(binding,store,oracle,token);CHECK(w&&store.flushes==1);
    auto review=j::inspect(binding,store,token);CHECK(review&&review->last==j::Phase::planned&&review->recovery_review_required);
    CHECK((*w)->intent(a)&&store.flushes==2);
    review=j::inspect(binding,store,token);CHECK(review&&review->pending_intent&&review->verified_steps==0);
    CHECK((*w)->verified(a.expected)&&(*w)->intent(b)&&(*w)->verified(b.expected)&&(*w)->complete());
    CHECK(store.flushes==6&&store.data.size()==6*j::record_bytes);
    reject((*w)->intent(a),j::Error::retired);w->reset();
    review=j::inspect(binding,store,token);CHECK(review&&review->last==j::Phase::complete&&review->verified_steps==2&&review->recovery_review_required);
    const auto good=store.data;
    reject(j::Writer::create(binding,store,oracle,token),j::Error::denied);CHECK(store.data==good);
    unsigned torn=0,mutants=0;
    for(std::size_t n=0;n<good.size();++n){
        store.data.assign(good.begin(),good.begin()+static_cast<std::ptrdiff_t>(n));
        auto r=j::inspect(binding,store,token);
        if(n==0||n%j::record_bytes){CHECK(!r);++torn;}
        else CHECK(r&&r->recovery_review_required&&r->last!=j::Phase::complete);
    }
    for(std::size_t n=0;n<good.size();++n){
        store.data=good;store.data[n]^=std::byte{1};reject(j::inspect(binding,store,token),j::Error::corrupt);++mutants;
    }
    store.data=good;auto wrong=binding;++wrong.generation;reject(j::inspect(wrong,store,token),j::Error::corrupt);
    wrong=binding;wrong.plan=digest(8);reject(j::inspect(wrong,store,token),j::Error::corrupt);
    wrong=binding;wrong.backup=digest(8);reject(j::inspect(wrong,store,token),j::Error::corrupt);
    // Recomputed SHA-256 cannot turn an invalid schema/state into valid history.
    for(const std::size_t offset:{4u,6u,7u,8u,136u,180u}){
        store.data.assign(good.begin(),good.begin()+static_cast<std::ptrdiff_t>(j::record_bytes));
        store.data[offset]^=std::byte{1};
        const auto hash=thermion::platform::sha256(std::span<const std::byte>(store.data).first(192),token);CHECK(hash);
        std::copy(hash->begin(),hash->end(),store.data.begin()+192);
        reject(j::inspect(binding,store,token),j::Error::corrupt);
    }
    store.data=good;store.data.insert(store.data.end(),good.begin(),good.begin()+static_cast<std::ptrdiff_t>(j::record_bytes));
    reject(j::inspect(binding,store,token),j::Error::corrupt);
    {Memory m;auto invalid=binding;invalid.steps=1025;reject(j::Writer::create(invalid,m,oracle,token),j::Error::invalid);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);auto bad=a;bad.offset=1;reject((*x)->intent(bad),j::Error::denied);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);auto bad=a;bad.offset=0x400000;reject((*x)->intent(bad),j::Error::denied);}
    {Memory m;auto s=c::CancellationSource::create();CHECK(s);auto x=j::Writer::create(binding,m,oracle,s->token());CHECK(x);CHECK(s->request_cancel());reject((*x)->intent(a),j::Error::cancelled);CHECK(m.writes==1);}
    unsigned faults=0;
    for(auto f:{Fault::append_denied,Fault::short_append,Fault::flush_denied,Fault::readback_corrupt,Fault::ack_without_append,Fault::cancel_flush,Fault::lose_acl}){
        for(unsigned phase=0;phase<4;++phase){
            Memory m;auto s=c::CancellationSource::create();CHECK(s);m.cancel=&*s;
            if(phase==0){m.fault=f;reject(j::Writer::create(binding,m,oracle,s->token()),j::Error::uncertain);}
            else{
                auto x=j::Writer::create(binding,m,oracle,s->token());CHECK(x);
                if(phase>=2)CHECK((*x)->intent(a));
                if(phase==3){CHECK((*x)->verified(a.expected));CHECK((*x)->intent(b));CHECK((*x)->verified(b.expected));}
                m.fault=f;
                auto result=phase==1?(*x)->intent(a):phase==2?(*x)->verified(a.expected):(*x)->complete();
                reject(result,j::Error::uncertain);const auto writes=m.writes;
                reject((*x)->intent(a),j::Error::retired);CHECK(m.writes==writes);
            }
            m.f={true,true,true,true};
            const auto r=j::inspect(binding,m,token);if(r)CHECK(r->recovery_review_required);
            ++faults;
        }
    }
    for(unsigned mask=0;mask<15;++mask){
        Memory m;m.f={(mask&1u)!=0,(mask&2u)!=0,(mask&4u)!=0,(mask&8u)!=0};
        reject(j::Writer::create(binding,m,oracle,token),j::Error::denied);CHECK(!m.exists&&m.writes==0);
    }
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);reject((*x)->verified(a.expected),j::Error::denied);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);reject((*x)->intent(b),j::Error::denied);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);CHECK((*x)->intent(a));reject((*x)->intent(a),j::Error::denied);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);CHECK((*x)->intent(a));reject((*x)->verified(b.expected),j::Error::denied);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);CHECK((*x)->intent(a));oracle.read_ok=false;reject((*x)->verified(a.expected),j::Error::denied);oracle.read_ok=true;}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);reject((*x)->complete(),j::Error::denied);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);m.data[0]^=std::byte{1};reject((*x)->intent(a),j::Error::corrupt);}
    {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);oracle.live_ok=false;reject((*x)->intent(a),j::Error::denied);oracle.live_ok=true;}
    unsigned false_acks=0;
    for(auto fault:{ReadFault::omit_reserved,ReadFault::ack_only}){
        {Memory m;m.read_fault=fault;
            reject(j::Writer::create(binding,m,oracle,token),j::Error::uncertain);
            CHECK(m.writes==1&&m.data.size()==j::record_bytes);++false_acks;}
        {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);m.read_fault=fault;
            reject((*x)->intent(a),j::Error::corrupt);CHECK(m.writes==1);
            reject((*x)->intent(a),j::Error::retired);++false_acks;}
        {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);
            m.read_fault=fault;m.read_fault_after_flushes=2;
            reject((*x)->intent(a),j::Error::uncertain);CHECK(m.writes==2&&m.data.size()==2*j::record_bytes);
            reject((*x)->intent(a),j::Error::retired);++false_acks;}
        {Memory m;auto x=j::Writer::create(binding,m,oracle,token);CHECK(x);CHECK((*x)->intent(a));m.read_fault=fault;
            reject((*x)->check_pending(a),j::Error::corrupt);CHECK(m.writes==2);
            reject((*x)->verified(a.expected),j::Error::retired);++false_acks;}
        {Memory m;m.data=good;m.read_fault=fault;
            reject(j::inspect(binding,m,token),j::Error::corrupt);CHECK(m.data==good&&m.writes==0);++false_acks;}
    }
    std::cout<<"P04_06_JOURNAL_PASS torn="<<torn<<" byte_mutations="<<mutants<<" fault_cases="<<faults<<" false_ack_denials="<<false_acks<<" storage_denials=15 no_resume=1\n";
}
