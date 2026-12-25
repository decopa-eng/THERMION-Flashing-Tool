"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.join(__dirname,"..");
const read=p=>fs.readFileSync(path.join(root,p),"utf8");
const paths=["src/image_inspector/include/thermion/image/inspector.hpp","src/image_inspector/inspector.cpp"];
const allowed=new Set(["thermion/core/core.hpp","thermion/image/inspector.hpp","array","cstddef","cstdint","expected","span","optional","algorithm"]);
for(const p of paths){
 const src=read(p),inc=[...src.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);
 if(inc.some(x=>!allowed.has(x))||(src.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M05 include boundary");
}
const c=read("CMakeLists.txt"),m=JSON.parse(read("docs/ARCHITECTURE.json")).modules.find(x=>x.id==="M05");
if(JSON.stringify(m.deps)!=='["M01"]'||!c.includes("add_library(thermion_image STATIC src/image_inspector/inspector.cpp)")||
  !c.includes("target_link_libraries(thermion_image PUBLIC thermion_core)")||
  (c.match(/target_link_libraries\s*\(\s*thermion_image\b/g)||[]).length!==1)throw Error("M05 link boundary");
console.log("M05_BOUNDARY_PASS only M01; scoped include/link scan");
