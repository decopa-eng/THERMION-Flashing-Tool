#include <thermion/simulation/simulator.hpp>
#include <algorithm>

namespace thermion::simulation {
namespace {
constexpr bool power2(std::uint32_t n)noexcept{return n!=0&&(n&(n-1))==0;}
bool known(Fault f)noexcept{
    switch(f){
    case Fault::timeout_before:case Fault::ack_without_effect:case Fault::partial_disconnect:
    case Fault::complete_disconnect:case Fault::corrupt_read:case Fault::disconnect_before:return true;
    default:return false;
    }
}
bool range(std::uint32_t off,std::size_t n,std::uint32_t limit)noexcept{
    return n!=0&&core::ByteRange::make(off,n,limit).has_value();
}
}
Result<void> VirtualClock::advance(core::Tick delta) noexcept{
    const auto next=core::add(now_,delta);if(!next)return std::unexpected(Error::clock_overflow);
    now_=*next;return {};
}
Flash::Flash(Profile p,std::vector<std::byte>&& b,std::span<const Scheduled> s)noexcept:
    profile_(p),bytes_(std::move(b)),schedule_count_(s.size()){
    std::copy(s.begin(),s.end(),schedule_.begin());
}
Result<std::unique_ptr<Flash>> Flash::create(Profile p,Bytes initial,std::span<const Scheduled> s)noexcept{
    if(p.identity==0||p.geometry==0||p.geometry>8u*1024u*1024u||initial.size()!=p.geometry||
       !power2(p.erase_size)||p.geometry%p.erase_size!=0||!power2(p.page_size)||
       p.erase_size%p.page_size!=0||p.write_limit==0||p.write_limit>p.page_size||s.size()>64)
        return std::unexpected(Error::invalid);
    std::uint64_t prev=0;
    for(const auto& f:s){
        if(f.ordinal<=prev||!known(f.fault)||(f.fault!=Fault::partial_disconnect&&f.prefix!=0))
            return std::unexpected(Error::invalid);
        prev=f.ordinal;
    }
    try{return std::unique_ptr<Flash>(new Flash(p,std::vector<std::byte>(initial.begin(),initial.end()),s));}
    catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
Result<Flash::Session> Flash::connect()noexcept{
    if(connected_)return std::unexpected(Error::invalid);
    const auto next=core::add(generation_,std::uint64_t{1});if(!next)return std::unexpected(Error::exhausted);
    generation_=*next;connected_=true;return Session(this,generation_);
}
Result<void> Flash::session(Session s,const core::CancellationToken& c)const noexcept{
    if(c.cancelled())return std::unexpected(Error::cancelled);
    if(s.owner_!=this||s.generation_!=generation_)return std::unexpected(Error::stale);
    if(!connected_)return std::unexpected(Error::offline);
    return {};
}
Result<const Scheduled*> Flash::next()noexcept{
    const auto n=core::add(attempts_,std::uint64_t{1});if(!n)return std::unexpected(Error::exhausted);
    attempts_=*n;
    if(cursor_<schedule_count_&&schedule_[cursor_].ordinal==attempts_)return &schedule_[cursor_++];
    return nullptr;
}
Result<void> Flash::read(Session s,std::uint32_t off,std::span<std::byte> out,const core::CancellationToken& c)noexcept{
    if(const auto ok=session(s,c);!ok)return ok;
    if(out.size()>65536||!range(off,out.size(),profile_.geometry))return std::unexpected(Error::bounds);
    const auto n=next();if(!n)return std::unexpected(n.error());const auto* f=*n;
    if(f){
        if(f->fault==Fault::timeout_before)return std::unexpected(Error::timeout);
        if(f->fault==Fault::disconnect_before||f->fault==Fault::complete_disconnect||f->fault==Fault::partial_disconnect){
            disconnect();return std::unexpected(Error::disconnected);
        }
        if(f->fault==Fault::ack_without_effect)return std::unexpected(Error::mismatch);
    }
    std::copy_n(bytes_.begin()+off,out.size(),out.begin());
    if(f&&f->fault==Fault::corrupt_read)out[0]^=std::byte{1};
    return {};
}
Result<void> Flash::erase(Session s,std::uint32_t off,std::uint32_t count,const core::CancellationToken& c)noexcept{
    if(const auto ok=session(s,c);!ok)return ok;
    if(count!=profile_.erase_size||off%count!=0||!range(off,count,profile_.geometry))
        return std::unexpected(Error::bounds);
    const auto n=next();if(!n)return std::unexpected(n.error());const auto* f=*n;
    if(f){
        if(f->fault==Fault::timeout_before)return std::unexpected(Error::timeout);
        if(f->fault==Fault::disconnect_before){disconnect();return std::unexpected(Error::disconnected);}
        if(f->fault==Fault::ack_without_effect)return {};
        if(f->fault==Fault::corrupt_read)return std::unexpected(Error::mismatch);
    }
    const auto length=f&&f->fault==Fault::partial_disconnect?std::min(count,f->prefix):count;
    std::fill_n(bytes_.begin()+off,length,std::byte{255});
    if(f&&(f->fault==Fault::partial_disconnect||f->fault==Fault::complete_disconnect)){
        disconnect();return std::unexpected(Error::disconnected);
    }
    return {};
}
Result<void> Flash::write(Session s,std::uint32_t off,Bytes data,const core::CancellationToken& c)noexcept{
    if(const auto ok=session(s,c);!ok)return ok;
    if(data.size()>profile_.write_limit||!range(off,data.size(),profile_.geometry)||
       data.size()>profile_.page_size-off%profile_.page_size)return std::unexpected(Error::bounds);
    for(std::size_t i=0;i<data.size();++i)
        if((bytes_[off+i]&data[i])!=data[i])return std::unexpected(Error::needs_erase);
    const auto n=next();if(!n)return std::unexpected(n.error());const auto* f=*n;
    if(f){
        if(f->fault==Fault::timeout_before)return std::unexpected(Error::timeout);
        if(f->fault==Fault::disconnect_before){disconnect();return std::unexpected(Error::disconnected);}
        if(f->fault==Fault::ack_without_effect)return {};
        if(f->fault==Fault::corrupt_read)return std::unexpected(Error::mismatch);
    }
    const auto length=f&&f->fault==Fault::partial_disconnect?
        std::min(data.size(),static_cast<std::size_t>(f->prefix)):data.size();
    std::copy_n(data.begin(),length,bytes_.begin()+off);
    if(f&&(f->fault==Fault::partial_disconnect||f->fault==Fault::complete_disconnect)){
        disconnect();return std::unexpected(Error::disconnected);
    }
    return {};
}
Wire::Wire(std::span<const Exchange> s)noexcept:count_(s.size()){std::copy(s.begin(),s.end(),script_.begin());}
Result<std::unique_ptr<Wire>> Wire::create(std::span<const Exchange> s)noexcept{
    if(s.size()>script_cap)return std::unexpected(Error::invalid);
    for(const auto& x:s)if(x.request.size==0||x.request.size>frame_cap||x.reply.size>frame_cap||
       (x.drop&&x.disconnect)||(!x.drop&&!x.disconnect&&x.reply.size==0))return std::unexpected(Error::invalid);
    try{return std::unique_ptr<Wire>(new Wire(s));}
    catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
Result<Wire::Session> Wire::connect()noexcept{
    if(connected_)return std::unexpected(Error::invalid);
    const auto n=core::add(generation_,std::uint64_t{1});if(!n)return std::unexpected(Error::exhausted);
    generation_=*n;connected_=true;return Session(this,generation_);
}
void Wire::disconnect()noexcept{connected_=false;pending_=false;position_=0;}
Result<void> Wire::session(Session gen,const core::CancellationToken& c)const noexcept{
    if(c.cancelled())return std::unexpected(Error::cancelled);
    if(gen.owner_!=this||gen.generation_!=generation_)return std::unexpected(Error::stale);
    if(!connected_)return std::unexpected(Error::offline);
    return {};
}
Result<void> Wire::send(Session gen,Bytes in,const core::CancellationToken& c)noexcept{
    if(const auto ok=session(gen,c);!ok)return ok;
    if(pending_)return std::unexpected(Error::invalid);
    if(cursor_>=count_)return std::unexpected(Error::exhausted);
    const auto& x=script_[cursor_];
    if(in.size()!=x.request.size||!std::equal(in.begin(),in.end(),x.request.data.begin()))
        return std::unexpected(Error::mismatch);
    const auto ready=core::add(now(),x.delay);if(!ready)return std::unexpected(Error::clock_overflow);
    ++cursor_;ready_=*ready;position_=0;pending_=true;
    return {};
}
Result<std::size_t> Wire::receive(Session gen,std::span<std::byte> out,const core::CancellationToken& c)noexcept{
    if(const auto ok=session(gen,c);!ok)return std::unexpected(ok.error());
    if(out.empty()||out.size()>frame_cap)return std::unexpected(Error::bounds);
    if(!pending_||now()<ready_)return std::unexpected(Error::timeout);
    const auto& x=script_[cursor_-1];
    if(x.disconnect){disconnect();return std::unexpected(Error::disconnected);}
    if(x.drop){pending_=false;return std::unexpected(Error::timeout);}
    const auto n=std::min(out.size(),x.reply.size-position_);
    std::copy_n(x.reply.data.begin()+static_cast<std::ptrdiff_t>(position_),n,out.begin());
    position_+=n;if(position_==x.reply.size)pending_=false;
    return n;
}
}
