"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8").replace(/\r\n/g,"\n");
const h=read("src/flash_protocol/rom_wire.hpp"),c=read("src/flash_protocol/rom_wire.cpp");
if(!c.includes("case Kind::sync:return 8;case Kind::security:return 0x14;case Kind::read:return 0x0e;")||
!h.includes("frame_cap=76")||!c.includes("f.unrestricted!=Claim::yes")||!c.includes("retired_=true;"))throw Error("ROM scoped contract");
for(const s of [h,c])if(/CreateFile|native_port|thermion\/transport|write_flash|erase_flash|read_reg|write_reg/.test(s))throw Error("ROM physical authority");
console.log("M07_ROM_BOUNDARY_PASS private bounded offline codec; no mutation or native dispatch");
