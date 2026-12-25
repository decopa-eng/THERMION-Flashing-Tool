"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8").replace(/\r\n/g,"\n");
const files=["src/device_session/include/thermion/session/session.hpp","src/device_session/session.cpp","src/flash_protocol/include/thermion/protocol/session_model.hpp"];
const a=JSON.parse(read("docs/ARCHITECTURE.json")),m=a.modules.find(x=>x.id==="M08"),p=a.modules.find(x=>x.id==="M07");
if(JSON.stringify(m.deps)!=='["M01","M03","M07"]'||JSON.stringify(p.deps)!=='["M01","M04"]')throw Error("session graph");
const allow=new Set(["thermion/discovery/discovery.hpp","thermion/protocol/session_model.hpp","thermion/session/session.hpp","thermion/core/core.hpp","optional","memory","string_view"]);
for(const file of files){
 const s=read(file),inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);
 if(inc.some(x=>!allow.has(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length||/CreateFile|EscapeCommFunction|native_port|thermion\/transport|write_flash|erase_flash/.test(s))throw Error("M08/M07 model boundary");
}
const c=read("src/device_session/session.cpp");
if(!c.includes("active_.reset();\n    const auto result=provider_->enter_boot_model()")||!c.includes("tracker_.current")||!c.includes("verifier_.accept"))throw Error("session authority");
console.log("M08_BOUNDARY_PASS typed synthetic M07, no raw transport or native admission");
