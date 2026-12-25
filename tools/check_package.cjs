"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const c=read("src/package_intake/intake.cpp"),h=read("src/package_intake/include/thermion/package/intake.hpp");
const roles=JSON.parse(read("docs/research/FACTORY-EVIDENCE.json")).localEvidence.roles;
for(const r of roles)if(!c.includes('{Role::'+r.role+',"'+r.file+'",'+r.offset+','+r.bytes+',"'+r.sha256+'"}'))throw Error("catalog drift");
if(!h.includes("friend Result<Staged> stage_factory")||!c.includes("detail::stage_catalog(manifest,profile,catalog,files,token)"))throw Error("factory construction");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|filesystem|write_flash|erase_flash/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("package authority");
console.log("M06_PACKAGE_BOUNDARY_PASS exact catalog; no native access");
