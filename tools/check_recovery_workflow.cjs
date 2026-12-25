"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/workflow/include/thermion/workflow/workflow.hpp"),c=read("src/workflow/workflow.cpp"),x=read("src/flash_executor/include/thermion/executor/contract.hpp");
for(const s of [h,c,x])if(/executor\.hpp|erase_sector|program_page|issue_boot|\.reset\s*\(|\.arm\s*\(|\.dispatch\s*\(|native_port|CreateFile|thermion\/transport/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M17/M14 public capability boundary");
for(const s of ["backup::load_full","e.prior_retired","p.generation>=b.generation","id.after","e.accept(r.consent)","verification::verify","observer.observe"])if(!c.includes(s))throw Error("workflow contract "+s);
console.log("M17_WORKFLOW_BOUNDARY_PASS no direct mutation or reset capability");
