#include <thermion/reporting/report.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
namespace r=thermion::reporting;
namespace j=thermion::journal;
namespace c=thermion::core;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const r::Result<T>& v,r::Error e){CHECK(!v&&v.error()==e);}
constexpr j::Digest digest(unsigned n){j::Digest d{};d[0]=static_cast<std::byte>(n);return d;}
constexpr j::Binding binding{987654321,876543210,765432109,1,digest(10),digest(11)};
constexpr r::Identity identity{binding.device,binding.generation,binding.operation};
constexpr j::Step step{0,0,4096,digest(12)};
struct Journal final:j::Store{
    std::vector<std::byte> data;bool created{};
    j::Facts facts()const noexcept override{return {true,true,true,true};}
    j::Result<void> create_new(std::uint64_t)noexcept override{if(created)return std::unexpected(j::Error::denied);created=true;return {};}
    j::Result<std::size_t> size()const noexcept override{return data.size();}
    j::Result<std::size_t> append(std::span<const std::byte> s)noexcept override{
        try{data.insert(data.end(),s.begin(),s.end());return s.size();}catch(...){return std::unexpected(j::Error::allocation);}
    }
    j::Result<void> flush()noexcept override{return {};}
    j::Result<std::size_t> read(std::size_t off,std::span<std::byte> s)noexcept override{
        if(off>data.size()||s.size()>data.size()-off)return std::unexpected(j::Error::io);
        std::copy_n(data.begin()+static_cast<std::ptrdiff_t>(off),s.size(),s.begin());return s.size();
    }
};
struct JournalWitness final:j::Verifier{
    bool live(const j::Binding& b)const noexcept override{return b==binding;}
    bool planned(const j::Binding& b,const j::Step& s)const noexcept override{return b==binding&&s==step;}
    bool readback(const j::Binding& b,const j::Step& s,const j::Digest& d)const noexcept override{return b==binding&&s==step&&d==step.expected;}
};
struct Witness final:r::Witness,r::ExportWitness{
    bool live=true; r::Approval expected{};
    bool accept(const r::Identity& id,const r::Observation&,const j::Binding* b)const noexcept override{return live&&id==identity&&(!b||*b==binding);}
    bool accept(const r::Approval& a)const noexcept override{return live&&a.sequence==expected.sequence&&a.digest==expected.digest&&a.expires==expected.expires;}
};
struct Clock final:c::Clock{mutable c::Tick t=1;c::Result<c::Tick> now()const noexcept override{return t++;}};
enum class Fault{none,begin,short_append,seal,short_stage,stage_ack,corrupt_stage,publish_lost,ack_only,read_ack,corrupt_committed,acl_lost};
struct Sink final:r::Sink{
    std::map<std::uint64_t,std::vector<std::byte>> saved;std::vector<std::byte> stage;
    r::Facts f{true,true,true,true,true};std::uint64_t key{};bool active{};
    Fault fault{};unsigned begins{},publishes{};
    c::CancellationSource* cancel_on_publish{};
    Witness* revoke_on_seal{};
    r::Facts facts()const noexcept override{return f;}
    r::Result<void> begin(std::uint64_t n,std::size_t cap)noexcept override{
        ++begins;if(active||saved.contains(n))return std::unexpected(r::Error::denied);
        if(fault==Fault::begin)return std::unexpected(r::Error::io);
        try{stage.clear();stage.reserve(cap);}catch(...){return std::unexpected(r::Error::allocation);}
        key=n;active=true;return {};
    }
    r::Result<std::size_t> append(std::span<const std::byte> s)noexcept override{
        CHECK(active);auto n=fault==Fault::short_append?s.size()-1:s.size();
        try{stage.insert(stage.end(),s.begin(),s.begin()+static_cast<std::ptrdiff_t>(n));}catch(...){return std::unexpected(r::Error::allocation);}
        if(fault==Fault::acl_lost)f.restricted=false;
        return n;
    }
    r::Result<void> seal()noexcept override{if(fault==Fault::seal)return std::unexpected(r::Error::io);if(fault==Fault::corrupt_stage)stage[0]^=std::byte{1};if(revoke_on_seal)revoke_on_seal->live=false;return {};}
    r::Result<std::size_t> staged_size()const noexcept override{return stage.size();}
    r::Result<std::size_t> read_staged(std::span<std::byte> s)noexcept override{
        if(s.size()!=stage.size())return std::unexpected(r::Error::io);
        if(fault==Fault::stage_ack)return s.size();
        std::copy(stage.begin(),stage.end(),s.begin());return fault==Fault::short_stage?s.size()-1:s.size();
    }
    r::Result<void> publish_new()noexcept override{
        ++publishes;if(fault==Fault::ack_only)return {};
        try{if(!saved.emplace(key,stage).second)return std::unexpected(r::Error::denied);}catch(...){return std::unexpected(r::Error::allocation);}
        if(fault==Fault::corrupt_committed)saved.at(key)[0]^=std::byte{1};
        if(cancel_on_publish)(void)cancel_on_publish->request_cancel();
        if(fault==Fault::publish_lost)return std::unexpected(r::Error::io);
        return {};
    }
    void abandon_staging()noexcept override{stage.clear();active=false;}
    r::Result<std::size_t> committed_size(std::uint64_t n)const noexcept override{
        auto it=saved.find(n);if(it==saved.end())return std::unexpected(r::Error::missing);return it->second.size();
    }
    r::Result<std::size_t> read_committed(std::uint64_t n,std::span<std::byte> s)noexcept override{
        if(fault==Fault::read_ack)return s.size();
        auto it=saved.find(n);if(it==saved.end()||it->second.size()!=s.size())return std::unexpected(r::Error::io);
        std::copy(it->second.begin(),it->second.end(),s.begin());return s.size();
    }
};
int main(){
    auto cancel=c::CancellationSource::create();CHECK(cancel);const auto token=cancel->token();
    Witness witness;Journal journal;JournalWitness jw;const r::JournalSource src{binding,journal};
    auto writer=j::Writer::create(binding,journal,jw,token);CHECK(writer);
    const r::Observation success{r::Storage::flash_verified,r::Boot::observed,1};
    auto snap=r::project(identity,success,&src,witness,token);CHECK(snap&&snap->storage()==r::Storage::unknown&&snap->journal_state()==r::JournalState::incomplete);
    CHECK((*writer)->intent(step));
    snap=r::project(identity,{r::Storage::interrupted,r::Boot::not_tested,1},&src,witness,token);
    CHECK(snap&&snap->storage()==r::Storage::interrupted&&snap->pending_intent());
    CHECK((*writer)->verified(step.expected)&&(*writer)->complete());
    snap=r::project(identity,success,&src,witness,token);CHECK(snap&&snap->storage()==r::Storage::flash_verified&&snap->boot()==r::Boot::observed&&snap->verified_steps()==1);
    r::History history;const auto seq=history.append(*snap);CHECK(seq&&*seq==1);
    const auto entry=history.at(0);CHECK(entry);
    const auto json=r::serialize(*entry);CHECK(json&&json->size()<=r::export_cap);
    CHECK(*json=="{\"schema\":1,\"scope\":\"host_model\",\"sequence\":1,\"storage\":\"flash_verified\",\"boot\":\"observed\",\"journal\":\"complete\",\"planned_steps\":1,\"verified_steps\":1,\"pending_intent\":false,\"physical_acceptance\":false}\n");
    for(auto secret:{"987654321","876543210","765432109","SECRET","C:\\private","password","device","backup","digest"})CHECK(json->find(secret)==std::string::npos);
    auto other=identity;++other.operation;reject(r::project(other,success,&src,witness,token),r::Error::invalid);
    const auto good=journal.data;
    journal.data[0]^=std::byte{1};snap=r::project(identity,success,&src,witness,token);CHECK(snap&&snap->storage()==r::Storage::unknown&&snap->journal_state()==r::JournalState::unreadable);
    snap=r::project(identity,{r::Storage::blocked,r::Boot::not_tested,1},&src,witness,token);CHECK(snap&&snap->storage()==r::Storage::unknown&&snap->journal_state()==r::JournalState::unreadable);
    journal.data=good;witness.live=false;snap=r::project(identity,success,&src,witness,token);CHECK(snap&&snap->storage()==r::Storage::unknown&&snap->boot()==r::Boot::unknown);witness.live=true;
    snap=r::project(identity,{r::Storage::no_write_verified,r::Boot::not_tested,0},nullptr,witness,token);CHECK(snap&&snap->storage()==r::Storage::no_write_verified&&snap->journal_state()==r::JournalState::not_supplied);
    reject(r::project(identity,{r::Storage::blocked,r::Boot::observed,0},nullptr,witness,token),r::Error::invalid);
    reject(r::project(identity,{static_cast<r::Storage>(255),r::Boot::unknown,0},nullptr,witness,token),r::Error::invalid);
    reject(r::project(identity,{r::Storage::unknown,r::Boot::unknown,1025},nullptr,witness,token),r::Error::invalid);
    for(std::size_t n=1;n<r::history_cap;++n){auto x=history.append(*snap);CHECK(x&&*x==n+1);}
    reject(history.append(*snap),r::Error::full);reject(history.discard_oldest(2,false),r::Error::denied);
    CHECK(history.size()==r::history_cap&&history.at(0)->sequence()==1);
    CHECK(history.discard_oldest(2,true)&&history.size()==r::history_cap-2&&history.at(0)->sequence()==3);
    auto x=history.append(*snap);CHECK(x&&*x==r::history_cap+1);
    reject(history.at(history.size()),r::Error::missing);reject(history.discard_oldest(0,true),r::Error::invalid);
    static_assert(!std::is_constructible_v<r::Entry,std::uint64_t,r::Snapshot>);
    auto approval=[&](const r::Entry& e){
        auto text=r::serialize(e);CHECK(text);auto sha=thermion::platform::sha256(std::as_bytes(std::span<const char>(text->data(),text->size())),token);CHECK(sha);
        return r::Approval{e.sequence(),*sha,100};
    };
    Sink sink;Clock clock;witness.expected=approval(*entry);
    CHECK(r::export_local(*entry,witness.expected,witness,sink,clock,token)&&sink.saved.contains(1)&&!sink.active);
    const auto retained=sink.saved.at(1);clock.t=1;reject(r::export_local(*entry,witness.expected,witness,sink,clock,token),r::Error::denied);
    CHECK(sink.saved.at(1)==retained);
    unsigned faults=0;
    for(auto f:{Fault::begin,Fault::short_append,Fault::seal,Fault::short_stage,Fault::stage_ack,Fault::corrupt_stage,Fault::publish_lost,Fault::ack_only,Fault::read_ack,Fault::corrupt_committed,Fault::acl_lost}){
        const auto row=history.at(faults);CHECK(row);const auto e=*row;witness.expected=approval(e);clock.t=1;sink.fault=f;
        auto result=r::export_local(e,witness.expected,witness,sink,clock,token);
        CHECK(!result&&!sink.active&&sink.saved.at(1)==retained);
        if(f==Fault::publish_lost||f==Fault::ack_only||f==Fault::read_ack||f==Fault::corrupt_committed)CHECK(result.error()==r::Error::uncertain);
        sink.f={true,true,true,true,true};++faults;
    }
    sink.fault=Fault::none;
    for(unsigned n=0;n<31;++n){
        sink.f={(n&1u)!=0,(n&2u)!=0,(n&4u)!=0,(n&8u)!=0,(n&16u)!=0};
        const auto starts=sink.begins;clock.t=1;witness.expected=approval(*entry);
        reject(r::export_local(*entry,witness.expected,witness,sink,clock,token),r::Error::denied);CHECK(sink.begins==starts);
    }
    sink.f={true,true,true,true,true};clock.t=100;reject(r::export_local(*entry,witness.expected,witness,sink,clock,token),r::Error::denied);
    clock.t=1;auto wrong=witness.expected;wrong.digest[0]^=std::byte{1};reject(r::export_local(*entry,wrong,witness,sink,clock,token),r::Error::denied);
    const auto late_row=history.at(20);CHECK(late_row);witness.expected=approval(*late_row);clock.t=1;
    const auto publishes=sink.publishes;sink.revoke_on_seal=&witness;
    CHECK(!r::export_local(*late_row,witness.expected,witness,sink,clock,token)&&sink.publishes==publishes&&!sink.active);
    sink.revoke_on_seal=nullptr;witness.live=true;
    auto late_cancel=c::CancellationSource::create();CHECK(late_cancel);sink.cancel_on_publish=&*late_cancel;clock.t=1;
    reject(r::export_local(*late_row,witness.expected,witness,sink,clock,late_cancel->token()),r::Error::uncertain);
    CHECK(sink.saved.contains(late_row->sequence())&&sink.saved.at(1)==retained&&!sink.active);
    sink.cancel_on_publish=nullptr;
    CHECK(cancel->request_cancel());reject(r::project(identity,success,&src,witness,token),r::Error::cancelled);reject(r::export_local(*entry,witness.expected,witness,sink,clock,token),r::Error::cancelled);
    std::cout<<"P05_02_REPORTING_PASS storage_denials=31 fault_cases="<<faults<<" history_cap="<<r::history_cap<<" canonical_redaction=1 late_revocation=1 late_cancel=1\n";
}
