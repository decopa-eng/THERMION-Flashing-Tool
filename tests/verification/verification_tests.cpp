#include <thermion/verification/verify.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
namespace v=thermion::verification;
namespace c=thermion::core;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
struct Clock final:c::Clock{
    c::Tick tick=1;bool fail=false;
    c::Result<c::Tick> now()const noexcept override{if(fail)return std::unexpected(c::Error::invalid_argument);return tick;}
};
enum class Fault{none,short_read,long_read,io,ack_only,omit_last,lose_lease,cancel,expiry,regression,clock_error};
struct Source final:v::ReadModel{
    v::Binding bound{};
    std::span<const std::byte> bytes{};
    Clock& clock;
    c::CancellationSource* cancellation{};
    bool live=true;unsigned calls{},fault_at=1;
    Fault fault{};
    explicit Source(Clock& x):clock(x){}
    bool qualified(const v::Binding& b)const noexcept override{return live&&b==bound;}
    c::Result<std::size_t> read(const v::Binding& b,std::uint32_t off,std::span<std::byte> out)noexcept override{
        CHECK(b==bound&&off==calls*v::chunk&&out.size()==v::chunk);++calls;
        if(calls==fault_at){
            switch(fault){
            case Fault::short_read:return out.size()-1;
            case Fault::long_read:return out.size()+1;
            case Fault::io:return std::unexpected(c::Error::invalid_argument);
            case Fault::ack_only:return out.size();
            case Fault::omit_last:std::copy_n(bytes.begin()+off,out.size()-1,out.begin());return out.size();
            case Fault::lose_lease:live=false;break;
            case Fault::cancel:if(cancellation)(void)cancellation->request_cancel();break;
            case Fault::expiry:clock.tick=b.expires;break;
            case Fault::regression:clock.tick=0;break;
            case Fault::clock_error:clock.fail=true;break;
            default:break;
            }
        }
        std::copy_n(bytes.begin()+off,out.size(),out.begin());return out.size();
    }
};
struct Oracle final:v::EvidenceModel{
    v::Binding bound{};bool ok=true;
    Source* revoke{};mutable unsigned calls{};unsigned revoke_at{};
    bool accept(const v::Binding& b)const noexcept override{
        ++calls;if(revoke&&calls==revoke_at)revoke->live=false;
        return ok&&b==bound;
    }
};
int main(){
    auto cs=c::CancellationSource::create();CHECK(cs);auto token=cs->token();
    std::vector<std::byte> old(v::geometry,std::byte{0xa5}),after=old;
    // Include changed and retained bytes in one sector, untouched OTA1 and
    // last byte, with planned changes across a chunk boundary.
    after[0]=std::byte{1};after[4095]=std::byte{2};after[65535]=std::byte{3};after[65536]=std::byte{4};
    const auto old_owned=c::OwnedBytes::copy_of(old,v::geometry),after_owned=c::OwnedBytes::copy_of(after,v::geometry);
    CHECK(old_owned&&after_owned);
    const auto oh=thermion::platform::sha256(old,token),ah=thermion::platform::sha256(after,token);CHECK(oh&&ah);
    v::Binding b{1,2,3,4,v::geometry,100,{},*oh,*ah,v::History::reconciled};b.plan[0]=std::byte{1};
    Clock clock;Source src(clock);Oracle oracle;
    auto prepare=[&](v::Binding x,std::span<const std::byte> bytes){
        clock.tick=1;clock.fail=false;src.bound=x;src.bytes=bytes;src.live=true;src.calls=0;src.fault=Fault::none;src.fault_at=1;src.cancellation=nullptr;
        oracle.bound=x;oracle.ok=true;oracle.revoke=nullptr;oracle.calls=0;oracle.revoke_at=0;
    };
    auto verify=[&](v::Binding x){return v::verify(x,*old_owned,*after_owned,src,oracle,clock,token);};
    prepare(b,after);auto r=verify(b);
    CHECK(r.status==v::Status::exact&&r.full_match&&r.matched_digest==*ah&&r.compared==v::geometry&&src.calls==64);
    CHECK(r.first_mismatch==v::no_offset&&r.mismatched_sectors==0);
    auto broken=after;broken[0]^=std::byte{1};broken[1]^=std::byte{1};broken[65535]^=std::byte{1};broken[0x1f0000]^=std::byte{1};broken.back()^=std::byte{1};
    prepare(b,broken);r=verify(b);
    CHECK(r.status==v::Status::mismatch&&!r.full_match&&r.compared==v::geometry&&r.first_mismatch==0);
    CHECK(r.changed_mismatches==2&&r.retained_mismatches==3&&r.mismatched_sectors==4&&r.matched_digest==v::Digest{});
    // One corrupt byte in each of all 1024 sectors, including retained regions.
    broken=after;for(std::uint32_t off=0;off<v::geometry;off+=v::sector)broken[off]^=std::byte{1};
    prepare(b,broken);r=verify(b);CHECK(r.status==v::Status::mismatch&&r.mismatched_sectors==1024&&r.changed_mismatches+r.retained_mismatches==1024);
    auto unknown=b;unknown.history=v::History::unknown;
    prepare(unknown,after);r=verify(unknown);CHECK(r.status==v::Status::uncertain&&r.reason==v::Reason::unknown_history&&r.full_match);
    auto no=b;no.after=no.before;no.history=v::History::no_mutation;
    prepare(no,old);r=v::verify(no,*old_owned,*old_owned,src,oracle,clock,token);CHECK(r.status==v::Status::no_write&&r.full_match&&r.compared==v::geometry);
    auto same=no;same.history=v::History::reconciled;
    prepare(same,old);r=v::verify(same,*old_owned,*old_owned,src,oracle,clock,token);CHECK(r.status==v::Status::exact&&r.full_match);
    prepare(no,old);src.fault=Fault::ack_only;r=v::verify(no,*old_owned,*old_owned,src,oracle,clock,token);
    CHECK(r.status==v::Status::mismatch&&!r.full_match&&r.retained_mismatches==v::chunk);
    prepare(b,after);src.fault=Fault::omit_last;src.fault_at=64;r=verify(b);
    CHECK(r.status==v::Status::mismatch&&r.first_mismatch==v::geometry-1&&r.retained_mismatches==1);
    unsigned faults=0;
    for(auto f:{Fault::short_read,Fault::long_read,Fault::io,Fault::lose_lease,Fault::expiry,Fault::regression,Fault::clock_error}){
        for(unsigned at:{1u,64u}){
            prepare(b,after);src.fault=f;src.fault_at=at;
            r=verify(b);CHECK(r.status==v::Status::uncertain&&!r.full_match&&r.compared==(at-1)*v::chunk&&r.matched_digest==v::Digest{});
            ++faults;
        }
    }
    prepare(b,broken);src.fault=Fault::short_read;src.fault_at=64;
    r=verify(b);CHECK(r.status==v::Status::uncertain&&!r.full_match&&r.mismatched_sectors==1008);
    for(unsigned i=0;i<8;++i){
        auto x=b;switch(i){case 0:x.device=0;break;case 1:x.generation=0;break;case 2:x.operation=0;break;case 3:x.reader=0;break;
        case 4:x.capacity=0x800000;break;case 5:x.plan={};break;case 6:x.history=static_cast<v::History>(255);break;default:x.before[0]^=std::byte{1};break;}
        prepare(x,after);r=verify(x);CHECK(r.status==v::Status::uncertain&&r.reason==v::Reason::invalid&&src.calls==0);
    }
    auto contradictory=b;contradictory.history=v::History::no_mutation;
    prepare(contradictory,after);r=verify(contradictory);CHECK(r.reason==v::Reason::invalid&&src.calls==0);
    auto wrong_after=b;wrong_after.after[0]^=std::byte{1};
    prepare(wrong_after,after);r=verify(wrong_after);CHECK(r.reason==v::Reason::invalid&&src.calls==0);
    prepare(b,after);clock.tick=b.expires;r=verify(b);CHECK(r.reason==v::Reason::expired&&src.calls==0);
    prepare(b,after);oracle.ok=false;r=verify(b);CHECK(r.reason==v::Reason::unqualified&&src.calls==0);
    prepare(b,after);++src.bound.generation;r=verify(b);CHECK(r.reason==v::Reason::unqualified&&src.calls==0);
    prepare(b,after);oracle.revoke=&src;oracle.revoke_at=1;r=verify(b);CHECK(r.reason==v::Reason::unqualified&&src.calls==0);
    prepare(b,after);oracle.revoke=&src;oracle.revoke_at=130;r=verify(b);
    CHECK(r.status==v::Status::uncertain&&!r.full_match&&r.compared==v::geometry&&r.reason==v::Reason::unqualified);
    prepare(b,after);auto short_owner=c::OwnedBytes::copy_of(std::span(old).first(4096),v::geometry);CHECK(short_owner);
    r=v::verify(b,*short_owner,*after_owned,src,oracle,clock,token);CHECK(r.reason==v::Reason::invalid&&src.calls==0);
    prepare(b,after);auto cancel=c::CancellationSource::create();CHECK(cancel);src.cancellation=&*cancel;src.fault=Fault::cancel;src.fault_at=64;
    r=v::verify(b,*old_owned,*after_owned,src,oracle,clock,cancel->token());
    CHECK(r.reason==v::Reason::cancelled&&r.status==v::Status::uncertain&&!r.full_match&&r.compared==63*v::chunk);
    std::cout<<"P04_07_VERIFICATION_PASS geometry="<<v::geometry<<" corrupt_sectors=1024 read_faults="<<faults<<" no_write_distinct=1\n";
}
