"use strict";
// Narrow M01 boundary check; not a general C++ dependency scanner.
const fs=require("node:fs"),path=require("node:path"),root=path.join(__dirname,"..");
const p="src/core/include/thermion/core/core.hpp";
const text=fs.readFileSync(path.join(root,p),"utf8"),cmake=fs.readFileSync(path.join(root,"CMakeLists.txt"),"utf8");
const allowed=new Set(["concepts","cstddef","cstdint","expected","limits","new","span","stdexcept","stop_token","type_traits","utility","vector"]);
const includes=[...text.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(x=>x[1]);
if(includes.length!==12||includes.some(x=>!allowed.has(x))||new Set(includes).size!==12||
   (text.match(/^\s*#\s*include\b/gm)||[]).length!==includes.length)throw Error("M01 include boundary");
if(!cmake.includes("add_library(thermion_core INTERFACE)")||/target_link_libraries\s*\(\s*thermion_core\b/.test(cmake))throw Error("M01 link boundary");
const arch=JSON.parse(fs.readFileSync(path.join(root,"docs/ARCHITECTURE.json"),"utf8"));
if(arch.modules.find(x=>x.id==="M01")?.deps.length!==0)throw Error("M01 graph boundary");
console.log("M01_BOUNDARY_PASS 12 standard headers, no declared link dependency; scoped scan");
