"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/reporting/include/thermion/reporting/report.hpp"),c=read("src/reporting/report.cpp"),cm=read("CMakeLists.txt");
for(const s of [h,c]){
 const inc=[...s.matchAll(/^\s*#\s*include\s*<([^>]+)>\s*$/gm)].map(m=>m[1]);
 if(inc.some(x=>!["thermion/journal/journal.hpp","thermion/reporting/report.hpp","array","optional","string","algorithm"].includes(x))||(s.match(/^\s*#\s*include\b/gm)||[]).length!==inc.length)throw Error("M16 include boundary");
 if(/CreateFile|filesystem|native_port|thermion\/transport|erase_sector|program_page|Writer::|\.create_new\s*\(/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M16 authority boundary");
}
if(!cm.includes("target_link_libraries(thermion_reporting PUBLIC thermion_core thermion_digest thermion_journal)")||!c.includes("journal::inspect")||!c.includes("s.publish_new()")||!c.includes("s.read_committed")||!c.includes("physical_acceptance"))throw Error("M16 contract");
console.log("M16_REPORTING_BOUNDARY_PASS fixed redacted schema, local sink only");
