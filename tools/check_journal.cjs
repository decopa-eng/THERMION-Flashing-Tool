"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/operation_journal/include/thermion/journal/journal.hpp"),c=read("src/operation_journal/journal.cpp");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|write_flash|erase_flash|filesystem|\bresume\s*\(/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M13 authority boundary");
if(!h.includes("recovery_review_required{true}")||!c.includes("s_.flush()")||!c.includes("s.create_new(b.operation)")||!c.includes("actual!=*record"))throw Error("M13 journal contract");
console.log("M13_JOURNAL_BOUNDARY_PASS append-only model; no native mutation or resume");
