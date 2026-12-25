"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const h=read("src/backup_vault/include/thermion/backup/vault.hpp"),c=read("src/backup_vault/vault.cpp");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|write_flash|erase_flash|filesystem/.test(s.replace(/\/\/[^\n]*/g,"")))throw Error("M11 boundary");
if(!h.includes("friend Result<Receipt> capture")||!c.includes("store.publish_new()")||!c.includes("store.read_committed")||!c.includes("store.read_staged")||!c.includes("platform::sha256"))throw Error("M11 receipt boundary");
console.log("M11_BACKUP_BOUNDARY_PASS model only; exclusive create-new and readback");
