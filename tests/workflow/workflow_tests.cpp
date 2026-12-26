#include "../verification_harness/executor_fixture.hpp"
#include <thermion/workflow/workflow.hpp>
#include <thermion/workflow/display_source.hpp>
#include <thermion/session/session.hpp>
#include <thermion/package/intake.hpp>
#include "optimization.hpp"
#include <string>
namespace w=thermion::workflow;
struct Operation {
    c::CancellationSource source;
    c::CancellationToken token;
    Journal journal;
    Device dev;
    Vault vault;
    std::optional<m::Plan> plan;
    std::optional<k::Receipt> backup;
    std::unique_ptr<Oracle> oracle;
    std::unique_ptr<j::Writer> writer;
    std::unique_ptr<p::ModelPolicy> policy;
    p::Binding bound{};
    x::PlanIdentity id{};
    v::Binding vb{};
    Clock clock;
    std::optional<w::Prior> retired_history;
    static c::CancellationSource make_source(){auto s=c::CancellationSource::create();CHECK(s);return std::move(*s);}
    Operation(const Buffer& initial,const Buffer& payload,std::vector<std::uint32_t> offsets,
        std::uint64_t generation=2,std::uint64_t operation=91,k::Kind kind=k::Kind::pre_operation_full):
        source(make_source()),token(source.token()),dev(initial,source,journal){
        dev.offsets=std::move(offsets);dev.backup_kind=kind;
        TableOracle md5;const p::PlanningFacts facts{p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,p::Observation::yes,4096};
        auto z=m::make_plan(own(initial),own(payload),m::Variant::factory,facts,true,md5,token);
        CHECK(z&&z->blocks().size()==dev.offsets.size());
        for(std::size_t n=0;n<dev.offsets.size();++n)CHECK(z->blocks()[n].offset==dev.offsets[n]);
        plan.emplace(std::move(*z));
        const auto map=w::display_plan(*plan);CHECK(map&&map->known);
        for(std::size_t i=0;i<map->marks.size();++i){const auto off=static_cast<std::uint32_t>(i)*w::display::sector_bytes;
            const bool changed=std::find(dev.offsets.begin(),dev.offsets.end(),off)!=dev.offsets.end();
            CHECK(map->marks[i]==(changed?w::display::Mark::planned_write:w::display::Mark::expected_retained));}
        auto identity=x::identify(*plan,token);CHECK(identity);id=*identity;
        bound=make_binding(static_cast<std::uint32_t>(dev.offsets.size()),generation);bound.operation=operation;bound.plan=id.plan;bound.before=id.before;
        dev.backup_bound={bound.device,21,bound.provider,generation,operation,m::geometry};
        const std::array range{k::Range{0,m::geometry}};
        const auto saved=k::capture({dev.backup_bound,operation,kind,range},dev,vault,token);CHECK(saved);backup.emplace(*saved);bound.backup=backup->digest();
        oracle=std::make_unique<Oracle>(dev,journal,vault,*backup,token);
        oracle->jb={bound.device,bound.generation,bound.operation,bound.steps,bound.plan,bound.backup};
        if(bound.steps){auto log=j::Writer::create(oracle->jb,journal,*oracle,token);CHECK(log);writer=std::move(*log);bound.journal=writer->head();}
        oracle->bound=bound;dev.bound=bound;oracle->id=id;oracle->admitted=true;oracle->allow_partial=kind==k::Kind::partial_recovery_full;
        vb={bound.device,bound.generation,bound.operation,99,m::geometry,100000,bound.plan,bound.before,id.after,bound.steps?v::History::reconciled:v::History::no_mutation};
        oracle->vb=vb;dev.verify_bound=vb;
        auto model=p::ModelPolicy::create(bound,*oracle);CHECK(model);policy=std::move(*model);
    }
    void retire_for_restart(){
        CHECK(policy&&writer&&policy->state()==p::State::RECOVERY_REQUIRED);
        retired_history=w::Prior{bound.device,bound.generation,bound.operation,backup->digest(),writer->head()};
        // The prior operation's live authority and writer do not survive.
        writer.reset();policy.reset();CHECK(!writer&&!policy);
    }
    w::Request request(w::Mode mode=w::Mode::factory,Operation* prior=nullptr){
        w::Request r{};r.mode=mode;r.binding=bound;r.verification=vb;r.fresh=&*backup;r.fresh_store=&vault;
        if(prior){
            CHECK(prior->retired_history&&!prior->writer&&!prior->policy);
            r.prior=*prior->retired_history;
            r.original=&*prior->backup;r.original_store=&prior->vault;
        }
        r.consent={bound,mode,r.prior,id.after,operation_serial(),100000,true,true};return r;
    }
    std::uint64_t operation_serial()const noexcept{return bound.operation+1000;}
};
struct Bridge final:w::Evidence,w::ModelRun,w::ObservationModel{
    Operation& op;Operation* prior{};w::Approval approval{};
    bool consent_ok=true,preflight_ok=true,allow_boot=true,observe_ok=true,deny_prior=false;
    unsigned runs{},observations{},resets{};
    explicit Bridge(Operation& operation):op(operation){}
    bool preflight(const w::Request& r,const x::PlanIdentity& id)const noexcept override{
        return preflight_ok&&r.binding==op.bound&&id.plan==op.id.plan&&id.before==op.id.before&&id.after==op.id.after;
    }
    bool accept(const w::Approval& a)const noexcept override{return consent_ok&&a==approval;}
    bool prior_retired(const w::Prior& p0)const noexcept override{
        if(deny_prior||!prior||prior->writer||prior->policy||!prior->retired_history||p0!=*prior->retired_history||
           prior->journal.data.size()<j::record_bytes||!std::equal(p0.journal.begin(),p0.journal.end(),prior->journal.data.end()-32))return false;
        const auto r=j::inspect(prior->oracle->jb,prior->journal,op.token);
        return r&&r->recovery_review_required&&r->pending_intent;
    }
    bool accept(const w::BootApproval& a)const noexcept override{return allow_boot&&a.binding==op.bound&&a.serial==9999;}
    p::GuardReceipt guard(const p::Binding& b,p::State s,p::Event e)noexcept override{
        const auto* edge=p::find_edge(s,e);CHECK(edge);return make_proof(b,edge->guard,s,e);
    }
    x::Report run(const m::Plan& plan,const p::Binding& b,p::ModelPolicy& model,const v::Binding& vb,const c::Clock& clock,const c::CancellationToken& token)noexcept override{
        ++runs;CHECK(op.writer&&consent_ok);return x::execute(plan,b,model,*op.writer,op.dev,*op.oracle,vb,op.dev,*op.oracle,clock,token);
    }
    std::optional<p::Binding> observe(const w::BootApproval& a,p::ModelPolicy& model,const c::Clock& clock,const c::CancellationToken& token)noexcept override{
        ++observations;CHECK(accept(a));
        auto g=guard(a.binding,p::State::BOOT_REVIEW,p::Event::approved_reset);g.expires=a.expires;
        auto tick=clock.now();if(!tick)return std::nullopt;
        auto permit=model.issue_boot(g,*tick,token);if(!permit)return std::nullopt;
        tick=clock.now();if(!tick||!model.reset(*permit,g,*tick,token))return std::nullopt;
        ++resets;op.dev.rom_live=false;op.oracle->boot_ok=observe_ok;
        if(op.clock.sample)op.clock.sample(op.clock.context);
        if(!observe_ok)return std::nullopt;
        auto fresh=a.binding;++fresh.generation;
        const auto proof=guard(fresh,p::State::BOOT_OBSERVING,p::Event::observed_expected_boot);
        tick=clock.now();if(!tick||!model.advance(p::Event::observed_expected_boot,proof,*tick,token))return std::nullopt;
        return fresh;
    }
};
w::Result run(Operation& op,Bridge& b,const w::Request& r){
    b.approval=r.consent;return w::run(r,*op.plan,*op.policy,b,b,op.dev,*op.oracle,op.clock,op.token);
}
w::Result finish(Operation& op,Bridge& b,const w::BootApproval* a=nullptr){
    return w::finish(op.bound,*op.policy,b,a,b,op.clock,op.token);
}
void no_write(unsigned boot){
    Fixture f;Operation op(f.expected,f.payload,{});Bridge b(op);auto r=op.request();
    const auto result=run(op,b,r);CHECK(result.storage==w::Status::no_write_verified&&b.runs==0&&op.dev.calls==0);
    w::BootApproval a{op.bound,9999,100000,true,true};
    if(boot==2)b.observe_ok=false;
    if(boot==3)a.slot_confirmed=false;
    const auto end=finish(op,b,boot?&a:nullptr);
    CHECK(end.storage==w::Status::no_write_verified&&op.dev.calls==0);
    if(boot==0)CHECK(end.boot==w::Boot::not_tested&&!end.recovery_required&&b.resets==0&&op.policy->state()==p::State::COMPLETE);
    else if(boot==1)CHECK(end.boot==w::Boot::observed&&!end.recovery_required&&b.resets==1&&op.policy->state()==p::State::COMPLETE);
    else CHECK(end.boot==w::Boot::unknown&&end.recovery_required&&b.resets==(boot==2?1u:0u));
    CHECK(finish(op,b,&a).storage==w::Status::blocked&&b.resets<2);
}
void factory(){
    Fixture f;auto initial=f.expected;
    for(const std::uint32_t off:{0u,0x8000u,0x9000u,0xe000u,0x10000u})initial[off]=std::byte{0};
    Operation op(initial,f.payload,{0x9000,0x10000,0,0x8000,0xe000});Bridge b(op);const auto r=op.request();
    auto result=run(op,b,r);
    CHECK(result.storage==w::Status::flash_verified&&!result.recovery_required&&op.dev.bytes==f.expected&&b.runs==1);
    CHECK(finish(op,b).boot==w::Boot::not_tested&&op.policy->state()==p::State::COMPLETE);
    CHECK(run(op,b,r).storage==w::Status::blocked&&b.runs==1&&b.resets==0);
}
void denial(unsigned fault){
    Fixture f;Operation op(f.expected,f.payload,{});Bridge b(op);auto r=op.request();
    switch(fault){
    case 0:r.consent.data_loss_ack=false;break;case 1:r.consent.retained_ota_risk_ack=false;break;
    case 2:r.consent.binding.generation++;break;case 3:r.consent.target[0]^=std::byte{1};break;
    case 4:b.consent_ok=false;break;case 5:b.preflight_ok=false;break;
    case 6:r.consent.expires=1;break;case 7:r.verification.reader=op.bound.provider;break;
    case 8:op.vault.bytes[0]^=std::byte{1};break;case 9:r.mode=w::Mode::rollback;r.consent.mode=r.mode;break;
    case 10:op.dev.final_corrupt=true;break;case 11:r.fresh=nullptr;break;
    default:r.verification.history=v::History::unknown;break;
    }
    const auto result=run(op,b,r);CHECK(result.storage==w::Status::blocked&&b.runs==0&&op.dev.calls==0&&b.resets==0);
}
void restart(bool rollback,unsigned negative){
    Fixture f;auto old=f.expected;old[0x10000]=std::byte{0x44};
    Operation interrupted(old,f.payload,{0x10000});Bridge first(interrupted);
    interrupted.dev.fault=Fault::partial;interrupted.dev.fault_at=2;
    const auto broken=run(interrupted,first,interrupted.request());
    CHECK(broken.storage==w::Status::recovery_required&&broken.recovery_required&&interrupted.dev.calls==2);
    const auto history=j::inspect(interrupted.oracle->jb,interrupted.journal,interrupted.token);CHECK(history&&history->pending_intent);
    const auto original=interrupted.vault.bytes;
    CHECK(run(interrupted,first,interrupted.request()).storage==w::Status::blocked&&first.runs==1&&interrupted.dev.calls==2);
    interrupted.retire_for_restart();
    auto target=f.payload;if(rollback)target[53392]=std::byte{0x44};
    const auto generation=negative==1?2u:3u;
    const auto operation=negative==2?91u:92u;
    Operation fresh(interrupted.dev.bytes,target,{0x10000},generation,operation,k::Kind::partial_recovery_full);
    Bridge next(fresh);next.prior=&interrupted;
    auto r=fresh.request(rollback?w::Mode::rollback:w::Mode::recovery_factory,&interrupted);
    if(negative==3)next.deny_prior=true;
    if(negative==4){r.original=&*fresh.backup;r.original_store=&fresh.vault;}
    if(negative==5){r.consent.prior.journal[0]^=std::byte{1};}
    if(negative==6){r.prior.journal[0]^=std::byte{1};r.consent.prior=r.prior;}
    if(negative==7){r.mode=w::Mode::rollback;r.consent.mode=r.mode;}
    if(negative==8)interrupted.vault.bytes.back()^=std::byte{1};
    if(negative==9){fresh.oracle->consent_live=false;}
    if(negative==10){r.fresh_store=&interrupted.vault;}
    if(negative==11){r.consent.serial=0;}
    if(negative==12){interrupted.journal.data[0]^=std::byte{1};}
    const auto result=run(fresh,next,r);
    if(negative)CHECK(result.storage==w::Status::blocked&&fresh.dev.calls==0&&next.runs==0);
    else{
        CHECK(result.storage==w::Status::flash_verified&&next.runs==1);
        CHECK(fresh.dev.bytes==(rollback?old:f.expected));
        CHECK(finish(fresh,next).boot==w::Boot::not_tested);
    }
    if(negative==8)interrupted.vault.bytes=original;
    CHECK(interrupted.vault.bytes==original&&!interrupted.policy&&!interrupted.writer&&interrupted.retired_history);
}
// P04-10: join the independently tested session and provider models to the
// real M17/M14 composition. No native serial, public synthetic package trust,
// or boot capability is introduced by this harness.
namespace ss=thermion::session;
namespace pr=thermion::protocol;
namespace dd=thermion::discovery;
namespace opt=thermion::protocol::optimization;
namespace pkg=thermion::package;
struct Link final:LiveWitness,ss::ModelVerifier{
    struct Model final:pr::SessionModel{
        Link& link;
        explicit Model(Link& l):link(l){}
        pr::Result<void> open(pr::Selection s)noexcept override{
            CHECK(s.port==5&&!s.instance.empty()&&!link.opened);link.opened=true;++link.opens;return {};
        }
        pr::Result<pr::Passport> inspect()noexcept override{
            CHECK(link.opened);++link.reads;return link.observed;
        }
        pr::Result<void> enter_boot_model()noexcept override{++link.resets;return std::unexpected(pr::Error::denied);}
        void close()noexcept override{CHECK(link.opened);link.opened=false;++link.closes;}
    };
    dd::Tracker tracker;
    Operation& op;
    pr::Passport expected{},observed{};
    unsigned opens{},reads{},resets{},closes{},remove_at{};
    bool opened=false;
    std::unique_ptr<ss::Broker> broker;
    std::optional<ss::Broker::Lease> lease;
    explicit Link(Operation& operation):op(operation){
        const auto& b=op.bound;
        expected={b.device,b.qualification.observed_board,b.provider,b.qualification.observed_profile,b.geometry,5,pr::Security::unrestricted};
        observed=expected;
        auto bkr=ss::Broker::create(tracker,std::make_unique<Model>(*this),*this);CHECK(bkr);broker=std::move(*bkr);
        auto scan=tracker.begin_scan();CHECK(scan);
        const thermion::platform::Inventory rows=std::vector<thermion::platform::PortRecord>{{L"USB-SYNTHETIC-P04",L"COM5"}};
        CHECK(tracker.finish_scan(*scan,rows,op.token));
    }
    bool accept(const ss::OpenEvidence& e)const noexcept override{return e.operation==op.bound.operation&&e.expected==expected;}
    bool accept(const ss::BootEvidence&)const noexcept override{return false;}
    bool acquire(){
        const auto candidate=tracker.candidate(5,tracker.generation());CHECK(candidate);
        const ss::OpenEvidence e{*candidate,expected,ss::Verdict::yes,ss::Verdict::yes,ss::Verdict::yes,ss::Verdict::yes,op.bound.operation,100000};
        const auto now=op.clock.now();CHECK(now);
        auto l=broker->acquire(e,*now,op.token);
        if(!l)return false;
        lease.emplace(std::move(*l));CHECK(lease->generation()==op.bound.generation);
        return true;
    }
    bool current(const p::Binding& b)const noexcept override{
        if(!lease||b!=op.bound||lease->generation()!=b.generation)return false;
        const auto tick=op.clock.now();if(!tick)return false;
        const auto result=broker->inspect(*lease,*tick,op.token);
        return result&&*result==expected;
    }
    void command_completed(unsigned n)noexcept override{if(remove_at&&n==remove_at)tracker.invalidate();}
};
bool forged_package(const Fixture& fixture,const c::CancellationToken& token){
    constexpr std::array<std::string_view,5> roles{"bootloader","partition","nvs","ota_metadata","application"};
    const auto cat=pkg::factory_catalog();
    std::array<pkg::Input,5> in{};
    std::string manifest="THERMION-PACKAGE-V1\npanda-breath-c3-factory-v1\n";
    std::size_t pos=0;
    for(std::size_t i=0;i<cat.size();++i){
        const auto& item=cat[i];manifest+=roles[i];manifest+='|';manifest+=item.name;manifest+='|';
        manifest+=std::to_string(item.offset);manifest+='|';manifest+=std::to_string(item.length);manifest+='|';manifest+=item.sha256;manifest+='\n';
        in[i]={item.name,std::span<const std::byte>(fixture.payload).subspan(pos,item.length)};pos+=item.length;
    }
    CHECK(pos==fixture.payload.size());
    const auto result=pkg::stage_factory(manifest,in,token);
    CHECK(!result&&result.error()==pkg::Error::digest);
    return result.has_value();
}
void provider_integration(unsigned fault){
    Fixture f;auto initial=f.expected;initial[0x10000]=std::byte{0};
    Operation op(initial,f.payload,{0x10000},1);
    Link link(op);Bridge b(op);
    if(fault==5)++link.observed.board;
    const bool acquired=link.acquire();CHECK(acquired==(fault!=5));
    op.dev.witness=&link;
    constexpr opt::Facts qualified{opt::Evidence::yes,opt::Evidence::yes,opt::Evidence::yes,opt::Evidence::yes,opt::Evidence::yes};
    opt::Negotiation negotiation;
    const auto proposal=negotiation.begin(fault==4?opt::Engine::stub:opt::Engine::rom,qualified,op.bound.generation,0,0,100,op.token);
    CHECK(proposal.has_value()==(fault!=4));
    if(proposal)CHECK(negotiation.confirm(*proposal,op.bound.generation,opt::Evidence::yes,opt::Evidence::yes,1));
    else CHECK(proposal.error()==opt::Error::denied&&!opt::stub_admitted);
    if(fault==1)link.tracker.invalidate();
    if(fault==2)link.remove_at=1;
    if(fault==3)b.preflight_ok=forged_package(f,op.token);
    if(fault==4||fault==5)b.preflight_ok=false;
    const auto result=run(op,b,op.request());
    if(fault==0){
        CHECK(result.storage==w::Status::flash_verified&&op.dev.bytes==f.expected&&b.runs==1);
        CHECK(finish(op,b).boot==w::Boot::not_tested);
    }else if(fault==2){
        CHECK(result.storage==w::Status::recovery_required&&result.recovery_required&&op.dev.calls==1&&b.runs==1&&!link.broker->locked());
    }else CHECK(result.storage==w::Status::blocked&&op.dev.calls==0&&b.runs==0);
    CHECK(link.resets==0&&b.resets==0&&link.opens==1);
    if(link.broker->locked()){CHECK(link.lease&&link.broker->release(*link.lease));}
    CHECK(link.closes==1&&!link.opened);
    op.dev.witness=nullptr;
}
#include "ui_integration.hpp"
int main(int argc,char** argv){
    if(argc==2&&std::string_view(argv[1])=="--ui-integration"){ui_integration();return 0;}
    {using S=thermion::diagnostics::DumpStatus;using D=w::display::CrashState;
     using Summary=thermion::diagnostics::DumpSummary;
     const auto good=w::display_crash(Summary{S::elf32_riscv_structure_only,1,1,1,4,140,0,140});
     CHECK(good.state==D::elf&&good.notes==1&&good.declared_bytes==140);
     CHECK(w::display_crash(Summary{S::esp_idf_crc32_structure_only,1,1,1,4,140,28,196}).state==D::crc32);
     CHECK(w::display_crash(Summary{S::esp_idf_sha256_structure_only,1,1,1,4,140,28,224}).state==D::sha256);
     CHECK(w::display_crash(Summary{S::checksum_mismatch}).state==D::checksum_mismatch);
     CHECK(w::display_crash(Summary{S::cancelled,1}).state==D::malformed);
     CHECK(w::display_crash(Summary{S::elf32_riscv_structure_only,1,1,0,4,140,0,140}).state==D::malformed);
     CHECK(w::display_crash(Summary{static_cast<S>(255)}).state==D::unsupported);
     std::cout<<"F044_PROJECTION_PASS positive=4 denials=3\n";}
    factory();for(unsigned b=0;b<4;++b)no_write(b);
    for(unsigned n=0;n<13;++n)denial(n);
    restart(false,0);restart(true,0);
    for(unsigned n=1;n<=12;++n)restart(false,n);
    for(unsigned n=0;n<6;++n)provider_integration(n);
    std::cout<<"P04_10_PROVIDER_INTEGRATION_PASS cases=6 rom=1 denied=4 interrupted=1 stub_disabled=1 native_calls=0\n";
    std::cout<<"P04_09_WORKFLOW_PASS factory_roles=5 noop_boot_paths=4 preflight_denials=13 restart_positive=2 restart_denials=12 historical_only=1\n";
}
