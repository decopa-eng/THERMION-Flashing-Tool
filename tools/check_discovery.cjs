"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const native=read("src/platform/port_inventory_win.cpp"),model=read("src/device_discovery/discovery.cpp");
const allowed=["SetupDiGetClassDevsW","SetupDiEnumDeviceInfo","SetupDiGetDeviceInstanceIdW","SetupDiOpenDevRegKey","SetupDiDestroyDeviceInfoList","RegCloseKey","RegQueryValueExW","GetLastError","RegisterDeviceNotificationW","UnregisterDeviceNotification"];
for(const call of native.matchAll(/\b((?:SetupDi|Reg|CreateFile|WriteFile|ReadFile|DeviceIoControl|EscapeComm|SetComm|CM_|RegisterDeviceNotification|UnregisterDeviceNotification)[A-Za-z0-9_]*)\s*\(/g))
    if(!allowed.includes(call[1]))throw Error("non-passive API "+call[1]);
if(!native.includes("DIGCF_PRESENT")||!native.includes("KEY_QUERY_VALUE")||/KEY_(?:ALL_ACCESS|WRITE|SET_VALUE)/.test(native))throw Error("inventory access mode");
if(/windows\.h|setupapi\.h|CreateFile|DeviceIoControl/.test(model))throw Error("M03 platform boundary");
console.log("P03_PASSIVE_GUARD_PASS scoped API allowlist; no port open/reset");
