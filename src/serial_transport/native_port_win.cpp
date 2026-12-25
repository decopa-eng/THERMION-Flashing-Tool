#include "native_port.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <string>
namespace thermion::transport::detail {
namespace {
Completion error_result(DWORD e)noexcept{
    switch(e){
    case ERROR_IO_PENDING:case ERROR_IO_INCOMPLETE:return {CompletionKind::pending};
    case ERROR_OPERATION_ABORTED:return {CompletionKind::aborted};
    case ERROR_DEVICE_NOT_CONNECTED:case ERROR_GEN_FAILURE:case ERROR_INVALID_HANDLE:return {CompletionKind::removed};
    default:return {CompletionKind::failed};
    }
}
class NativePort final:public Backend{
    HANDLE port_,event_;
    OVERLAPPED ov_{};
    bool active_{};
public:
    NativePort(HANDLE p,HANDLE e)noexcept:port_(p),event_(e){}
    ~NativePort()override{
        // Defensive fallback; normal owner drains first.
        if(active_){cancel();(void)wait_terminal();}
        CloseHandle(event_);CloseHandle(port_);
    }
    Completion start(Direction d,std::span<std::byte> b)noexcept override{
        if(active_)return {CompletionKind::pending};
        if(b.empty()||b.size()>buffer_limit||!ResetEvent(event_))return {CompletionKind::failed};
        ov_={};ov_.hEvent=event_;
        const auto n=static_cast<DWORD>(b.size());
        const BOOL ok=d==Direction::read?ReadFile(port_,b.data(),n,nullptr,&ov_):WriteFile(port_,b.data(),n,nullptr,&ov_);
        if(ok){active_=true;return poll();}
        const auto r=error_result(GetLastError());
        active_=r.kind==CompletionKind::pending;return r;
    }
    Completion poll()noexcept override{
        if(!active_)return {CompletionKind::failed};
        DWORD count=0;
        if(GetOverlappedResult(port_,&ov_,&count,FALSE)){active_=false;return {CompletionKind::success,count};}
        const auto r=error_result(GetLastError());
        if(r.kind!=CompletionKind::pending)active_=false;
        return r;
    }
    void cancel()noexcept override{if(active_)(void)CancelIoEx(port_,&ov_);}
    Completion wait_terminal()noexcept override{
        if(!active_)return {CompletionKind::failed};
        // Driver may not finish promptly. Never release a live OVERLAPPED or buffer.
        for(;;){
            DWORD count=0;
            if(GetOverlappedResult(port_,&ov_,&count,TRUE)){active_=false;return {CompletionKind::success,count};}
            const auto r=error_result(GetLastError());
            if(r.kind!=CompletionKind::pending){active_=false;return r;}
        }
    }
};
}
Result<std::unique_ptr<Backend>> open_exclusive(std::uint16_t number,const NativeAdmission&)noexcept{
    if(number==0)return std::unexpected(Error::invalid);
    // No admitted caller exists. Opening can change line state at the driver;
    // P03-03/P07 must qualify it before providing any construction path.
    try{
        const auto path=std::wstring(L"\\\\.\\COM")+std::to_wstring(number);
        HANDLE port=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,nullptr);
        if(port==INVALID_HANDLE_VALUE)return std::unexpected(Error::io_failure);
        HANDLE event=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!event){CloseHandle(port);return std::unexpected(Error::io_failure);}
        auto* obj=new(std::nothrow) NativePort(port,event);
        if(!obj){CloseHandle(event);CloseHandle(port);return std::unexpected(Error::allocation);}
        return std::unique_ptr<Backend>(obj);
    }catch(const std::bad_alloc&){return std::unexpected(Error::allocation);}
}
}
