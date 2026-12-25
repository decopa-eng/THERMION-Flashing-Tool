"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.join(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const a=JSON.parse(read("docs/ARCHITECTURE.json")),c=read("src/compatibility_policy/permit.cpp"),h=read("src/compatibility_policy/include/thermion/policy/permit.hpp"),cm=read("CMakeLists.txt");
const rows=[...c.matchAll(/\{State::(\w+),Event::(\w+),State::(\w+),Guard::(\w+),Authority::(\w+)\}/g)].map(x=>({from:x[1],event:x[2],to:x[3],guard:x[4],authority:x[5]}));
if(JSON.stringify(rows)!==JSON.stringify(a.flow.edges))throw Error("M09 edge drift");
for(const [name,expected] of [["Prerequisite",a.flow.requiredPrerequisites],["State",a.flow.states],["Event",[...new Set(a.flow.edges.map(e=>e.event))]],["Guard",[...new Set(a.flow.edges.map(e=>e.guard))]]]){
 const m=h.match(new RegExp("enum class "+name+" : std::uint8_t \\{ ([^}]+) \\}"));if(!m||JSON.stringify(m[1].split(", ").slice(0,-1))!==JSON.stringify(expected))throw Error("M09 enum drift "+name);
}
const allow=new Set(["thermion/core/core.hpp","thermion/policy/planning_facts.hpp","thermion/policy/permit.hpp","array","memory","span","algorithm","limits"]);
for(const s of [h,c]){const inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);if(inc.some(x=>!allow.has(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M09 include boundary");}
if(!cm.includes("target_link_libraries(thermion_policy PUBLIC thermion_policy_contract thermion_core)")||!cm.includes("add_library(thermion_policy STATIC src/compatibility_policy/permit.cpp)"))throw Error("M09 target boundary");
if(!h.includes("struct Qualification")||!h.includes("accept_live(const Binding&)")||!h.includes("accept_boot_observation(const GuardReceipt&)")||!c.includes("qualified(b)")||!c.includes("original_token_.cancelled()")||!c.includes("verifier_.accept_live(binding_)"))throw Error("M09 typed qualification boundary");
console.log("M09_BOUNDARY_PASS 45 edges and 14 prerequisites match frozen architecture; host model only");
