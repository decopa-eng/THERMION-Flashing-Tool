"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/flash_executor/executor.hpp"),c=read("src/flash_executor/executor.cpp");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|erase_all|write_reg|reset\s*\(/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M14 physical boundary");
for(const s of ["policy.checkpoint","log.check_pending","log.intent","log.verified","verification::verify","Command::proven_no_effect","attempt<2"])if(!c.includes(s))throw Error("M14 contract "+s);
console.log("M14_EXECUTOR_BOUNDARY_PASS private synthetic provider; no native access");
