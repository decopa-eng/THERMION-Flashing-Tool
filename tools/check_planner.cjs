"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.join(__dirname,"..");
const read=p=>fs.readFileSync(path.join(root,p),"utf8");
const files=["src/recovery_planner/include/thermion/planner/planner.hpp","src/recovery_planner/planner.cpp","src/compatibility_policy/include/thermion/policy/planning_facts.hpp"];
const allowed=new Set(["thermion/core/core.hpp","thermion/image/inspector.hpp","thermion/policy/planning_facts.hpp","thermion/planner/planner.hpp","array","cstddef","cstdint","expected","span","algorithm","utility"]);
for(const p of files){const s=read(p),inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(x=>x[1]);if(inc.some(x=>!allowed.has(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M10/M09 planning boundary");}
const a=JSON.parse(read("docs/ARCHITECTURE.json")),c=read("CMakeLists.txt"),h=read(files[0]);
if(JSON.stringify(a.modules.find(x=>x.id==="M10").deps)!=='["M01","M05","M09"]'||!c.includes("target_link_libraries(thermion_planner PUBLIC thermion_core thermion_image thermion_policy_contract)")||(c.match(/target_link_libraries\s*\(\s*thermion_planner\b/g)||[]).length!==1)throw Error("M10 link boundary");
const rows=[...h.matchAll(/\{Role::(\w+),(0x[0-9a-f]+|\d+),(\d+),(0x[0-9a-f]+)\}/g)].map(x=>({role:x[1],offset:Number(x[2]),bytes:Number(x[3])}));
if(JSON.stringify(rows)!==JSON.stringify(a.factoryEvidence.roles.map(({role,offset,bytes})=>({role,offset,bytes}))))throw Error("catalog drift");
console.log("M10_BOUNDARY_PASS M01/M05/M09 descriptive contract, catalog 5/5");
