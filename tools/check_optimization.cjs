"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/flash_protocol/optimization.hpp"),c=read("src/flash_protocol/optimization.cpp");
if(!h.includes("stub_admitted=false")||!c.includes("engine!=Engine::rom")||!c.includes("retired_=true;")||!h.includes("output_cap=input_cap+11"))throw Error("optimization admission");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|MEM_BEGIN|MEM_DATA|MEM_END|write_flash|erase_flash|zlib\.h/.test(s))throw Error("physical or dependency boundary");
console.log("M07_OPTIMIZATION_BOUNDARY_PASS stub disabled; no physical transport or external codec dependency");
