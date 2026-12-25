#include <thermion/session/session.hpp>
namespace thermion::session {
namespace {
constexpr bool yes(Verdict v)noexcept{return v==Verdict::yes;}
bool valid(const protocol::Passport& p)noexcept{
    return p.device!=0&&p.board!=0&&p.provider!=0&&p.profile!=0&&
        p.chip==5&&p.geometry==0x400000&&p.security==protocol::Security::unrestricted;
}
protocol::Selection selection(const discovery::Candidate& c)noexcept{return {c.instance(),c.port(),c.generation()};}
}
Result<std::unique_ptr<Broker>> Broker::create(const discovery::Tracker& t,
    std::unique_ptr<protocol::SessionModel> p,const ModelVerifier& v)noexcept{
    if(!p)return std::unexpected(Error::invalid);
    try{return std::unique_ptr<Broker>(new Broker(t,std::move(p),v,std::make_shared<const Identity>()));}
    catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
Broker::~Broker(){invalidate();}
void Broker::invalidate()noexcept{
    // Invalidate authority before closing even if provider reports uncertain state.
    active_.reset();session_token_={};
    if(opened_){opened_=false;provider_->close();}
}
bool Broker::owns(const Lease& l)const noexcept{
    return active_&&l.owner_&&l.owner_==identity_&&l.generation_==generation_;
}
Result<Broker::Lease> Broker::acquire(const OpenEvidence& e,core::Tick now,const core::CancellationToken& token)noexcept{
    if(active_)return std::unexpected(Error::busy);
    if(now<last_)return std::unexpected(Error::clock_regression);
    last_=now;
    if(token.cancelled())return std::unexpected(Error::cancelled);
    if(!tracker_.current(e.candidate))return std::unexpected(Error::stale);
    if(now>=e.expires)return std::unexpected(Error::expired);
    if(!valid(e.expected)||e.operation==0||e.operation<=last_operation_||
       !yes(e.isolation)||!yes(e.open_close_profile)||!yes(e.exclusive)||!yes(e.consent)||!verifier_.accept(e))
        return std::unexpected(Error::denied);
    if(e.candidate.generation()<=last_scan_)return std::unexpected(Error::stale);
    const auto gen=core::add(generation_,std::uint64_t{1});
    if(!gen)return std::unexpected(Error::exhausted);
    try{active_.emplace(e);}catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
    // Consume operation on any attempted open, including failures.
    generation_=*gen;last_operation_=e.operation;last_scan_=e.candidate.generation();session_token_=token;
    if(token.cancelled()||!tracker_.current(e.candidate)){invalidate();return std::unexpected(token.cancelled()?Error::cancelled:Error::stale);}
    opened_=true;
    const auto ok=provider_->open(selection(active_->candidate));
    if(!ok){invalidate();return std::unexpected(Error::provider);}
    Lease lease(identity_,generation_);
    const auto observed=inspect(lease,now,token);
    if(!observed)return std::unexpected(observed.error());
    return lease;
}
Result<void> Broker::check(const Lease& l,core::Tick now,const core::CancellationToken& token)noexcept{
    if(!owns(l))return std::unexpected(Error::stale);
    if(now<last_){invalidate();return std::unexpected(Error::clock_regression);}
    last_=now;
    if(token.cancelled()||session_token_.cancelled()){invalidate();return std::unexpected(Error::cancelled);}
    if(now>=active_->expires){invalidate();return std::unexpected(Error::expired);}
    if(!tracker_.current(active_->candidate)){invalidate();return std::unexpected(Error::stale);}
    if(!verifier_.accept(*active_)){invalidate();return std::unexpected(Error::denied);}
    if(!tracker_.current(active_->candidate)){invalidate();return std::unexpected(Error::stale);}
    if(token.cancelled()||session_token_.cancelled()){invalidate();return std::unexpected(Error::cancelled);}
    return {};
}
Result<protocol::Passport> Broker::inspect(const Lease& l,core::Tick now,const core::CancellationToken& token)noexcept{
    if(const auto ok=check(l,now,token);!ok)return std::unexpected(ok.error());
    const auto p=provider_->inspect();
    if(!p){invalidate();return std::unexpected(Error::provider);}
    if(const auto ok=check(l,now,token);!ok)return std::unexpected(ok.error());
    if(!valid(*p)||*p!=active_->expected){invalidate();return std::unexpected(Error::mismatch);}
    return *p;
}
Result<void> Broker::enter_boot(const Lease& l,const BootEvidence& e,core::Tick now,const core::CancellationToken& token)noexcept{
    if(const auto ok=check(l,now,token);!ok)return ok;
    if(now>=e.expires)return std::unexpected(Error::expired);
    if(e.candidate!=active_->candidate||e.expected!=active_->expected||e.operation!=active_->operation||
       e.generation!=generation_||!yes(e.isolation)||!yes(e.reset_profile)||!yes(e.explicit_consent)||!verifier_.accept(e))
        return std::unexpected(Error::denied);
    const auto observed=inspect(l,now,token);
    if(!observed)return std::unexpected(observed.error());
    if(!verifier_.accept(e)){invalidate();return std::unexpected(Error::denied);}
    if(const auto ok=check(l,now,token);!ok)return ok;
    if(token.cancelled()||session_token_.cancelled()){invalidate();return std::unexpected(Error::cancelled);}
    const auto original=session_token_;
    // Boot is a distinct model operation. Old lease retired BEFORE dispatch.
    active_.reset();
    const auto result=provider_->enter_boot_model();
    invalidate();
    if(token.cancelled()||original.cancelled())return std::unexpected(Error::cancelled);
    if(!result)return std::unexpected(Error::provider);
    return {}; // model reset request completed, not boot or physical success
}
Result<void> Broker::release(const Lease& l)noexcept{
    if(!owns(l))return std::unexpected(Error::stale);
    invalidate();return {};
}
}
