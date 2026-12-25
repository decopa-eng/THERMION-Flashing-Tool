#include <thermion/platform/port_inventory.hpp>
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <setupapi.h>
#include <dbt.h>
#include <utility>
#include <array>
#include <new>

namespace thermion::platform {
namespace {
constexpr GUID com_interface{0x86e0d1e0,0x8089,0x11d0,{0x9c,0xe4,0x08,0x00,0x3e,0x30,0x1f,0x73}};
constexpr GUID ports_class{0x4d36e978,0xe325,0x11ce,{0xbf,0xc1,0x08,0x00,0x2b,0xe1,0x03,0x18}};
struct Set {HDEVINFO value;~Set(){if(value!=INVALID_HANDLE_VALUE)SetupDiDestroyDeviceInfoList(value);}};
struct Key {HKEY value;~Key(){if(value!=INVALID_HANDLE_VALUE)RegCloseKey(value);}};
}
Inventory enumerate_present_ports() noexcept {
    Set set{SetupDiGetClassDevsW(&ports_class,nullptr,nullptr,DIGCF_PRESENT)};
    if(set.value==INVALID_HANDLE_VALUE)return std::unexpected(InventoryError::unavailable);
    try{
        std::vector<PortRecord> rows;
        for(DWORD index=0;index<=inventory_limit;++index){
            SP_DEVINFO_DATA info{};info.cbSize=static_cast<DWORD>(sizeof(info));
            if(!SetupDiEnumDeviceInfo(set.value,index,&info)){
                if(GetLastError()==ERROR_NO_MORE_ITEMS)return rows;
                return std::unexpected(InventoryError::incomplete);
            }
            if(index==inventory_limit)return std::unexpected(InventoryError::limit);
            std::array<wchar_t,identity_limit+1> id{};
            DWORD required=0;
            if(!SetupDiGetDeviceInstanceIdW(set.value,&info,id.data(),static_cast<DWORD>(id.size()),&required)||
               required<2||required>id.size()||id[required-1]!=L'\0')
                return std::unexpected(InventoryError::incomplete);
            Key key{SetupDiOpenDevRegKey(set.value,&info,DICS_FLAG_GLOBAL,0,DIREG_DEV,KEY_QUERY_VALUE)};
            if(key.value==INVALID_HANDLE_VALUE)return std::unexpected(InventoryError::incomplete);
            std::array<wchar_t,32> port{};
            DWORD bytes=static_cast<DWORD>(sizeof(port)),type=0;
            if(RegQueryValueExW(key.value,L"PortName",nullptr,&type,reinterpret_cast<BYTE*>(port.data()),&bytes)!=ERROR_SUCCESS||
               type!=REG_SZ||bytes<2*sizeof(wchar_t)||bytes>sizeof(port)||bytes%sizeof(wchar_t)!=0||
               port[bytes/sizeof(wchar_t)-1]!=L'\0')
                return std::unexpected(InventoryError::incomplete);
            rows.push_back({std::wstring(id.data(),required-1),std::wstring(port.data(),bytes/sizeof(wchar_t)-1)});
        }
        return std::unexpected(InventoryError::limit);
    }catch(const std::bad_alloc&){return std::unexpected(InventoryError::allocation);}
}
PortNotifications::PortNotifications(PortNotifications&& other)noexcept:handle_(std::exchange(other.handle_,nullptr)){}
PortNotifications::~PortNotifications(){if(handle_)UnregisterDeviceNotification(handle_);}
std::expected<PortNotifications,InventoryError> PortNotifications::subscribe(void* window)noexcept{
    if(!window)return std::unexpected(InventoryError::unavailable);
    DEV_BROADCAST_DEVICEINTERFACE_W filter{};
    filter.dbcc_size=static_cast<DWORD>(sizeof(filter));filter.dbcc_devicetype=DBT_DEVTYP_DEVICEINTERFACE;
    filter.dbcc_classguid=com_interface;
    auto handle=RegisterDeviceNotificationW(window,&filter,DEVICE_NOTIFY_WINDOW_HANDLE);
    if(!handle)return std::unexpected(InventoryError::unavailable);
    return PortNotifications(handle);
}
}
