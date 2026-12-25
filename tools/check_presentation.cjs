"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const files=["src/workflow/include/thermion/workflow/display.hpp","src/presentation/include/thermion/presentation/view.hpp","src/presentation/view.cpp"];
for(const p of files){
 const s=read(p),inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);
 if(inc.some(x=>!["thermion/core/core.hpp","thermion/workflow/display.hpp","thermion/presentation/view.hpp","array","optional","string_view","algorithm"].includes(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M18 display include boundary");
 if(/ModelPolicy|Permit|erase_sector|program_page|native_port|CreateFile|thermion\/transport|\.dispatch\s*\(|\.arm\s*\(/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M18 authority boundary");
}
console.log("M18_PRESENTATION_BOUNDARY_PASS typed descriptive display only");
