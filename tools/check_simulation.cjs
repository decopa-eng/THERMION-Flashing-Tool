"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.join(__dirname,"..");
const read=p=>fs.readFileSync(path.join(root,p),"utf8");
const cm=read("CMakeLists.txt"),a=JSON.parse(read("docs/ARCHITECTURE.json"));
const t=a.modules.find(x=>x.id==="T01");
if(t.profile!=="test-only"||!t.deps.includes("M01"))throw Error("T01 graph");
const before=cm.slice(0,cm.indexOf("if(BUILD_TESTING)")),after=cm.slice(cm.indexOf("if(BUILD_TESTING)"));
if(before.includes("thermion_simulation")||before.includes("tests/simulation")||!after.includes("add_library(thermion_simulation STATIC tests/simulation/simulator.cpp)")||
  !after.includes("target_link_libraries(thermion_simulation PUBLIC thermion_core)")||
  !after.includes("target_link_libraries(simulation_tests PRIVATE thermion_simulation)"))throw Error("T01 target isolation");
function scan(dir){for(const x of fs.readdirSync(dir,{withFileTypes:true})){const p=path.join(dir,x.name);if(x.isDirectory())scan(p);else if(/\.(cpp|hpp|h|c)$/.test(x.name)&&/thermion\/simulation|tests\/simulation/.test(fs.readFileSync(p,"utf8")))throw Error("Production references T01");}}
scan(path.join(root,"src"));
const files=["tests/simulation/include/thermion/simulation/simulator.hpp","tests/simulation/simulator.cpp"];
const allow=new Set(["thermion/core/core.hpp","thermion/simulation/simulator.hpp","array","memory","vector","algorithm"]);
for(const p of files){const s=read(p),inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);if(inc.some(x=>!allow.has(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("T01 includes");}
console.log("T01_BOUNDARY_PASS test-only target; scoped source/link scan");
