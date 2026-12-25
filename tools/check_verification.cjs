"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/verification/include/thermion/verification/verify.hpp"),c=read("src/verification/verify.cpp");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|write_flash|erase_flash|filesystem|thermion\/planner|thermion\/policy/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M12 authority boundary");
if(!h.includes("geometry=0x400000")||!c.includes("offset<geometry")||!c.includes("scratch[n]!=after[pos]")||!c.includes("source.qualified(b)||!evidence.accept(b)||!source.qualified(b)")||!c.includes("History::unknown"))throw Error("M12 full geometry contract");
console.log("M12_VERIFICATION_BOUNDARY_PASS read-only full-geometry comparison; no authority");
