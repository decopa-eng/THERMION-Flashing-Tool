"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const n=read("src/serial_transport/native_port_win.cpp"),h=read("src/serial_transport/native_port.hpp"),c=read("src/serial_transport/transport.cpp");
if(!n.includes("GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OVERLAPPED")||
   !h.includes("NativeAdmission()=delete")||!n.includes("CancelIoEx(port_,&ov_)")||
   !n.includes("GetOverlappedResult(port_,&ov_,&count,TRUE)")||!c.includes("backend_->wait_terminal()"))throw Error("transport ownership/admission guard");
if(/\b(?:EscapeCommFunction|SetCommState|SetCommTimeouts|DeviceIoControl|PurgeComm)\s*\(/.test(n))throw Error("unqualified line/config access");
function walk(dir){for(const x of fs.readdirSync(dir,{withFileTypes:true})){const p=path.join(dir,x.name);if(x.isDirectory())walk(p);else if(/\.(cpp|hpp|h|c)$/.test(p)&&!p.includes(path.sep+"serial_transport"+path.sep)&&/open_exclusive|native_port\.hpp|CancelIoEx\s*\(|CreateFileW\s*\(/.test(fs.readFileSync(p,"utf8")))throw Error("raw access outside M04");}}
walk(path.join(root,"src"));
console.log("M04_GUARD_PASS exclusive overlapped native adapter, no admitted native caller or line control");
