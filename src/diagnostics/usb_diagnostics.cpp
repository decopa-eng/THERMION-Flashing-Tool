#include <thermion/diagnostics/usb_diagnostics.hpp>
namespace thermion::diagnostics {
namespace {
template<class E>constexpr bool known(E v,E max)noexcept{return static_cast<unsigned>(v)<=static_cast<unsigned>(max);}
constexpr Report result(Finding f,Advice a,bool retain)noexcept{return {f,retain?Advice::retain_resources:a,false,retain};}
}
Report diagnose(const Observation& o,std::uint64_t scan,std::uint64_t gen)noexcept{
    // Even a stale or inconsistent report must not imply that pending I/O is safe to free.
    const bool retain=o.transfer==Transfer::draining||!known(o.transfer,Transfer::draining);
    const auto report=[retain](Finding f,Advice a=Advice::stop_and_review)noexcept{return result(f,a,retain);};
    if(!known(o.inventory,Inventory::incomplete)||!known(o.driver,Driver::problem)||
       !known(o.access,Access::failed)||!known(o.transfer,Transfer::draining)||!known(o.identity,Identity::mismatch))
        return report(Finding::inconsistent);
    if(scan==0||o.scan!=scan||o.generation!=gen)return report(Finding::stale,Advice::refresh_passive);
    // Reject impossible combinations; absence never implies a missing driver,
    // generic access failures never imply another application holds the port.
    const bool io=o.transfer!=Transfer::unknown&&o.transfer!=Transfer::not_attempted;
    const bool inspected=o.identity==Identity::match||o.identity==Identity::mismatch;
    const bool active=o.access==Access::exclusive||io||inspected;
    const bool attempted=o.access==Access::locked||o.access==Access::denied||o.access==Access::failed;
    if((o.inventory!=Inventory::unique&&(active||attempted))||(gen==0&&active)||
       (gen!=0&&o.access!=Access::exclusive)||
       (attempted&&(o.driver==Driver::missing||o.driver==Driver::problem))||
       (io&&o.access!=Access::exclusive)||(inspected&&o.access!=Access::exclusive)||
       (active&&(o.driver==Driver::missing||o.driver==Driver::problem)))
        return report(Finding::inconsistent);
    if(o.inventory==Inventory::absent)return report(Finding::absent,Advice::refresh_passive);
    if(o.inventory==Inventory::ambiguous)return report(Finding::ambiguous,Advice::refresh_passive);
    if(o.inventory==Inventory::incomplete)return report(Finding::incomplete,Advice::refresh_passive);
    if(o.inventory==Inventory::unknown)return report(Finding::unknown,Advice::review_evidence);
    if(o.driver==Driver::missing)return report(Finding::driver_missing,Advice::check_driver_offline);
    if(o.driver==Driver::problem)return report(Finding::driver_problem,Advice::check_driver_offline);
    if(o.access==Access::locked)return report(Finding::locked,Advice::close_other_owner_manually);
    if(o.access==Access::denied)return report(Finding::access_denied,Advice::review_permissions);
    if(o.access==Access::failed)return report(Finding::access_failed);
    switch(o.transfer){
    case Transfer::draining:return report(Finding::draining,Advice::retain_resources);
    case Transfer::removed:return report(Finding::removed,Advice::refresh_passive);
    case Transfer::timeout:return report(Finding::timeout);
    case Transfer::cancelled:return report(Finding::cancelled);
    case Transfer::failed:return report(Finding::io_failed);
    default:break;
    }
    if(o.identity==Identity::mismatch)return report(Finding::identity_mismatch);
    if(o.identity==Identity::match&&o.transfer==Transfer::success&&o.driver==Driver::ready)
        return report(Finding::inspected_model,Advice::review_isolation);
    if(o.access==Access::not_attempted&&o.transfer==Transfer::not_attempted&&o.identity==Identity::not_inspected)
        return report(Finding::passive_candidate,Advice::review_isolation);
    return report(Finding::unknown,Advice::review_evidence);
}
}
