#include <thermion/transport/transport.hpp>
#include <algorithm>
#include <exception>
namespace thermion::transport {
Result<std::unique_ptr<Transport>> Transport::create(std::unique_ptr<Backend> b)noexcept{
    if(!b)return std::unexpected(Error::invalid);
    try{return std::unique_ptr<Transport>(new Transport(std::move(b)));}
    catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
Transport::~Transport(){
    shutdown();
    if(state_==State::draining){
        const auto terminal=backend_->wait_terminal();
        // A broken trusted backend must not permit use-after-free.
        if(terminal.kind==CompletionKind::pending)std::terminate();
        complete(terminal);
    }
}
Result<void> Transport::begin(Direction d,std::size_t n,core::Tick now,core::Tick duration,
    const core::CancellationToken& token,std::span<const std::byte> input)noexcept{
    if(state_==State::closed)return std::unexpected(Error::closed);
    if(state_!=State::idle)return std::unexpected(Error::busy);
    if(now<last_){shutdown();return std::unexpected(Error::clock_regression);}
    last_=now;
    if(token.cancelled())return std::unexpected(Error::cancelled);
    const auto end=core::add(now,duration);
    if(n==0||n>buffer_limit||duration==0||!end)return std::unexpected(Error::invalid);
    if(d==Direction::write)std::copy(input.begin(),input.end(),buffer_.begin());
    if(token.cancelled())return std::unexpected(Error::cancelled);
    token_=token;direction_=d;size_=n;deadline_=*end;transferred_=0;failed_=false;retire_=false;
    state_=State::pending;
    const auto result=backend_->start(d,std::span<std::byte>(buffer_).first(n));
    if(result.kind!=CompletionKind::pending){
        if(token_.cancelled()){failed_=true;retire_=true;error_=Error::cancelled;state_=State::draining;}
        complete(result);
    }else if(token_.cancelled())request_cancel(Error::cancelled);
    return {};
}
Result<void> Transport::read(std::size_t n,core::Tick now,core::Tick duration,const core::CancellationToken& c)noexcept{
    return begin(Direction::read,n,now,duration,c,{});
}
Result<void> Transport::write(std::span<const std::byte> data,core::Tick now,core::Tick duration,const core::CancellationToken& c)noexcept{
    return begin(Direction::write,data.size(),now,duration,c,data);
}
void Transport::request_cancel(Error reason)noexcept{
    if(state_!=State::pending)return;
    failed_=true;retire_=true;error_=reason;state_=State::draining;
    backend_->cancel(); // NEVER frees the buffer or the OVERLAPPED.
}
void Transport::complete(Completion r)noexcept{
    if(r.kind==CompletionKind::pending)return;
    if(state_!=State::draining){
        if(r.kind!=CompletionKind::success||r.bytes>size_){
            failed_=true;retire_=true;
            error_=r.bytes>size_?Error::invalid_completion:r.kind==CompletionKind::removed?Error::removed:
                r.kind==CompletionKind::aborted?Error::cancelled:Error::io_failure;
        }else if(direction_==Direction::write&&r.bytes!=size_){
            failed_=true;retire_=true;error_=Error::short_write;
        }else transferred_=r.bytes;
    }
    // Terminal only: kernel no longer borrows the buffer. Retire uncertain transport.
    if(retire_||shutdown_)backend_.reset();
    state_=shutdown_?State::closed:State::done;
}
void Transport::poll(core::Tick now)noexcept{
    if(state_!=State::pending&&state_!=State::draining)return;
    if(state_==State::pending){
        if(now<last_)request_cancel(Error::clock_regression);
        else if(token_.cancelled())request_cancel(Error::cancelled);
        else if(now>=deadline_)request_cancel(Error::timeout);
    }
    if(now>=last_)last_=now;
    const auto r=backend_->poll();
    if(r.kind!=CompletionKind::pending){
        if(state_==State::pending&&token_.cancelled()){failed_=true;retire_=true;error_=Error::cancelled;state_=State::draining;}
        complete(r);
    }else if(state_==State::pending&&token_.cancelled())request_cancel(Error::cancelled);
}
void Transport::shutdown()noexcept{
    shutdown_=true;
    if(state_==State::pending)request_cancel(Error::closed);
    if(state_==State::draining)return;
    backend_.reset();state_=State::closed;
}
Result<Outcome> Transport::take(std::span<std::byte> out)noexcept{
    if(state_==State::closed)return std::unexpected(Error::closed);
    if(state_!=State::done)return std::unexpected(Error::busy);
    if(failed_){state_=State::closed;return std::unexpected(error_);}
    if(token_.cancelled()){shutdown();return std::unexpected(Error::cancelled);}
    if(direction_==Direction::read){
        if(out.size()<transferred_)return std::unexpected(Error::invalid);
        if(transferred_!=0)std::copy_n(buffer_.begin(),transferred_,out.begin());
    }else if(!out.empty())return std::unexpected(Error::invalid);
    const Outcome result{direction_,transferred_,direction_==Direction::read&&transferred_!=size_};
    token_={};state_=State::idle;return result;
}
}
