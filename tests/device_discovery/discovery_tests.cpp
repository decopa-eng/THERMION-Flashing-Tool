#include <thermion/discovery/discovery.hpp>
#include <cstdlib>
#include <iostream>
#include <string>
using namespace thermion;
using namespace discovery;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAIL "<<__LINE__<<": "<<#x<<'\n';std::abort();}}while(false)
template<class T>void reject(const Result<T>& r,Error e){CHECK(!r&&r.error()==e);}
Result<void> refresh(Tracker& tracker,const platform::Inventory& rows,const core::CancellationToken& token){
    auto scan=tracker.begin_scan();CHECK(scan);return tracker.finish_scan(*scan,rows,token);
}
int main(){
    for(unsigned n=1;n<=65535;++n){const auto v=parse_com(L"com"+std::to_wstring(n));CHECK(v&&*v==n);}
    for(const auto* bad:{L"",L"COM",L"COM0",L"COM01",L"COM65536",L"COM999999",L"COM-1",L" COM5",L"COM5 ",L"COM5:",L"LPT1",L"COM５",L"\\\\.\\COM5"})
        CHECK(!parse_com(bad));
    CHECK(!parse_com(std::wstring_view(L"COM5\0x",6)));
    auto source=core::CancellationSource::create();CHECK(source);const auto token=source->token();
    Tracker tracker;platform::Inventory rows=std::vector<platform::PortRecord>{{L"USB\\VID_303A&PID_1001\\A",L"COM5"},{L"USB\\OTHER\\B",L"com12"},{L"PNP\\PARALLEL",L"LPT1"}};
    CHECK(refresh(tracker,rows,token)&&tracker.ready()&&tracker.count()==2);
    const auto gen=tracker.generation();auto old=tracker.candidate(5,gen);CHECK(old&&tracker.current(*old));
    reject(tracker.candidate(4,gen),Error::absent);
    tracker.invalidate();CHECK(!tracker.ready()&&!tracker.current(*old));
    reject(tracker.candidate(5,gen),Error::stale);
    CHECK(refresh(tracker,rows,token));CHECK(!tracker.current(*old));
    auto next=tracker.generation();CHECK(!tracker.current(*old));
    auto renewed=tracker.candidate(5,next);CHECK(renewed&&tracker.current(*renewed));
    Tracker foreign;while(foreign.generation()<next)CHECK(refresh(foreign,rows,token));
    CHECK(foreign.generation()==next&&!foreign.current(*renewed));
    auto swapped=rows;(*swapped)[0].instance=L"USB\\OTHER\\C";
    CHECK(refresh(tracker,swapped,token));CHECK(!tracker.current(*renewed));
    auto duplicate=rows;(*duplicate)[1].port=L"COM5";
    reject(refresh(tracker,duplicate,token),Error::ambiguous);CHECK(!tracker.ready()&&tracker.count()==0);
    duplicate=rows;(*duplicate)[1].instance=L"usb\\vid_303a&pid_1001\\a";
    reject(refresh(tracker,duplicate,token),Error::ambiguous);
    auto malformed=rows;(*malformed)[0].port=L"COM0005";reject(refresh(tracker,malformed,token),Error::incomplete);
    malformed=rows;(*malformed)[0].instance=std::wstring(513,L'A');reject(refresh(tracker,malformed,token),Error::incomplete);
    malformed=rows;(*malformed)[0].instance=std::wstring(L"A\0B",3);reject(refresh(tracker,malformed,token),Error::incomplete);
    platform::Inventory too_many=std::vector<platform::PortRecord>(257);reject(refresh(tracker,too_many,token),Error::incomplete);
    platform::Inventory failure=std::unexpected(platform::InventoryError::incomplete);
    reject(refresh(tracker,failure,token),Error::incomplete);
    platform::Inventory empty=std::vector<platform::PortRecord>{};CHECK(refresh(tracker,empty,token)&&tracker.count()==0);
    auto older=tracker.begin_scan();CHECK(older);
    tracker.invalidate();auto newer=tracker.begin_scan();CHECK(newer);
    reject(tracker.finish_scan(*older,rows,token),Error::stale);
    CHECK(tracker.finish_scan(*newer,rows,token)&&tracker.ready());
    reject(tracker.finish_scan(*newer,rows,token),Error::stale);CHECK(tracker.ready());
    auto abandoned=tracker.begin_scan();CHECK(abandoned);tracker.invalidate();
    reject(tracker.finish_scan(*abandoned,rows,token),Error::stale);CHECK(!tracker.ready());
    CHECK(refresh(tracker,rows,token));CHECK(source->request_cancel());
    reject(refresh(tracker,rows,token),Error::cancelled);CHECK(!tracker.ready());
#ifdef _WIN32
    // Force native symbol resolution without invoking actual OS inventory in CI.
    auto (*volatile native)() noexcept=&platform::enumerate_present_ports;
    auto (*volatile notify)(void*) noexcept=&platform::PortNotifications::subscribe;
    CHECK(notify!=nullptr);
    CHECK(native!=nullptr);
#endif
    std::cout<<"P03_01_DISCOVERY_PASS ports=65535 mock_only=1\n";
}
