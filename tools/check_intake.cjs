"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const c=read("src/platform/intake_win.cpp"),d=read("src/win32_ui/drop.cpp"),w=read("src/win32_ui/window.cpp"),m=read("src/package_intake/intake.cpp");
for(const x of ["NtCreateFile","a.RootDirectory=parent","synchronous|open_reparse","FILE_ATTRIBUTE_REPARSE_POINT","QueryDosDeviceW","FILE_SHARE_READ","identical(before,after)","pass<2","total_cap-total"])if(!c.includes(x))throw Error("intake "+x);
for(const x of ["DROPEFFECT_COPY","TYMED_HGLOBAL","CF_HDROP","OleInitialize","RegisterDragDrop","RevokeDragDrop","OleUninitialize","epoch!=q.epoch()"])if(!d.includes(x))throw Error("OLE "+x);
if(/WriteFile|DeviceIoControl|CreateProcess|ShellExecute|WinHttp|native_port/.test(c)||/capture\s*\(|stage_capture|ReadFile|CreateFile|ShellExecute|DROPEFFECT_MOVE/.test(d+w))throw Error("intake authority");
if(!m.includes("return stage_factory(manifest,files,token)"))throw Error("catalog bridge");
console.log("M02_M19_INTAKE_BOUNDARY_PASS local read only; UI paths only");
