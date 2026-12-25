"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/diagnostics/include/thermion/diagnostics/usb_diagnostics.hpp"),c=read("src/diagnostics/usb_diagnostics.cpp"),cm=read("CMakeLists.txt");
for(const s of [h,c]){
 const inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);
 if(inc.some(x=>!["thermion/core/core.hpp","thermion/diagnostics/usb_diagnostics.hpp","array"].includes(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M15 include boundary");
}
if(!cm.includes("target_link_libraries(thermion_diagnostics PUBLIC thermion_core thermion_backup)")||
   (cm.match(/target_link_libraries\s*\(\s*thermion_diagnostics\b/g)||[]).length!==1)throw Error("M15 link boundary");
if(!c.includes("return {f,retain?Advice::retain_resources:a,false,retain};")||/CreateFile|native_port|enter_boot|reset\s*\(|\bopen\s*\(|\bwrite\s*\(/.test(c))throw Error("M15 authority boundary");
const rh=read("src/diagnostics/include/thermion/diagnostics/read_only.hpp"),rc=read("src/diagnostics/read_only.cpp");
for(const s of [rh,rc]){
 const inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);
 if(inc.some(x=>!["thermion/backup/vault.hpp","thermion/diagnostics/read_only.hpp","array","string_view","algorithm"].includes(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M15 read-only include boundary");
 if(/CreateFile|native_port|enter_boot|\breset\s*\(|\bopen\s*\(|\bwrite\s*\(|erase_sector|program_page/.test(s))throw Error("M15 read-only authority boundary");
}
console.log("M15_USB_BOUNDARY_PASS pure diagnosis, no native access or reset");
