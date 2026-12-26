"use strict";
// R02 preparation: public-symbol origin inventory, not a complete linked-byte SBOM.
// Never emit symbols, addresses, raw map contents or full paths.
const fs=require("node:fs");
function parseMap(raw){
    if(typeof raw!=="string"||!raw.length||raw.length>8*1024*1024||raw.includes("\0"))throw Error("Map size or encoding");
    const pairs=new Map();
    let started=false,ended=false,publicRows=0,archiveRows=0,otherRows=0,linkerDefinedRows=0,absoluteRows=0,commonRows=0;
    function leaf(v,ext){
        const name=v.split(/[\\/]/).pop();
        if(!name||name.length>240||!/^[A-Za-z0-9_.$@+-]+$/.test(name)||!ext.test(name))throw Error("Unrecognized map origin");
        return name;
    }
    for(const line of raw.split(/\r?\n/)){
        if(/^\s*Address\s+Publics by Value\s+Rva\+Base\s+Lib:Object\s*$/i.test(line)){
            if(started)throw Error("Duplicate map public header");
            started=true;continue;
        }
        if(!started||ended)continue;
        if(/^\s*entry point at\s+[0-9a-f]{4}:[0-9a-f]{8,16}\s*$/i.test(line)){ended=true;continue;}
        if(!line.trim())continue;
        // Public symbol and address columns are intentionally never retained.
        const m=line.match(/^\s*[0-9a-f]{4}:[0-9a-f]{8,16}\s+\S+\s+[0-9a-f]{8,16}\s+((?:[fi]\s+)*)(.+?)\s*$/i);
        if(!m||++publicRows>65536)throw Error("Unrecognized or excessive map public row");
        const origin=m[2].trim();
        // MSVC MAP uses this exact pseudo-origin for linker-created symbols.
        // It is not an object or library, and must not be counted as one.
        if(origin.toLowerCase()==="<linker-defined>"){++linkerDefinedRows;++otherRows;continue;}
        if(origin.toLowerCase()==="<absolute>"){++absoluteRows;++otherRows;continue;}
        if(origin.toLowerCase()==="<common>"){++commonRows;++otherRows;continue;}
        if(/^\*(?:ABS|UND|IMPORT|LINKER)\*$/i.test(origin)){++otherRows;continue;}
        // Archive names in MAP commonly omit .lib; normalize that suffix.
        // Drive-colon in a standalone path is not an archive separator.
        const pair=origin.match(/^(.+?)\s*:\s*(.+)$/);
        if(!pair||/^[A-Za-z]:[\\/]/.test(origin)){
            try{leaf(origin,/\.(?:obj|o|dll)$/i);}
            catch{
                // Shape only; do not echo the unknown origin, path or symbol.
                throw Error(`Unrecognized standalone map origin: row=${publicRows} length=${origin.length} angle=${Number(/^<.*>$/.test(origin))} asterisk=${Number(/^\*.*\*$/.test(origin))} whitespace=${Number(/\s/.test(origin))} dot=${Number(origin.includes("."))}`);
            }
            ++otherRows;continue;
        }
        const lib=leaf(pair[1].trim(),/^[A-Za-z0-9_.$@+-]+$/).toLowerCase();
        const library=lib.endsWith(".lib")?lib:lib+".lib";
        const member=leaf(pair[2].trim(),/\.(?:obj|o|dll)$/i);
        ++archiveRows;
        const key=library+"|"+member;
        pairs.set(key,{library,member,publicSymbols:(pairs.get(key)?.publicSymbols||0)+1});
        if(pairs.size>8192)throw Error("Map member cap");
    }
    if(!started||!ended||!publicRows||!archiveRows||!pairs.size)throw Error(`Incomplete map evidence: header=${Number(started)} end=${Number(ended)} rows=${publicRows} archiveRows=${archiveRows}`);
    const members=[...pairs.values()].sort((a,b)=>a.library===b.library?(a.member<b.member?-1:a.member>b.member?1:0):(a.library<b.library?-1:1));
    const archives=[...new Set(members.map(x=>x.library))];
    if(!archives.includes("thermion_win32_ui.lib")||!archives.includes("libcmt.lib"))throw Error("Expected project and static CRT map origins absent");
    return {method:"MSVC_MAP_PUBLIC_SYMBOL_ORIGINS",publicRows,archiveRows,otherRows,linkerDefinedRows,absoluteRows,commonRows,uniquePairs:members.length,archives,members};
}
function selfTest(){
    const header=" Address Publics by Value Rva+Base Lib:Object";
    const end=" entry point at 0001:00000000";
    const rows=[
      " 0000:00000000 fake_absolute 0000000000000000 <absolute>",
      " 0001:00000000 fake_main 0000000140001000 f main.cpp.obj",
      " 0001:00000010 fake_crt 0000000140001010 f libcmt:exe_main.obj",
      " 0001:00000020 fake_ui 0000000140001020 f i thermion_win32_ui.lib:window.cpp.obj",
      " 0001:00000030 fake_dup 0000000140001030 libcmt : exe_main.obj",
      " 0002:00000000 fake_import 0000000140002000 kernel32:KERNEL32.dll",
      " 0000:00000000 fake_abs 0000000000000000 *ABS*",
      " 0000:00000000 fake_linker 0000000140000000 <linker-defined>",
      " 0001:00000040 fake_path 0000000140001040 f C:\\Build\\main.obj",
      " 0003:00000018 fake_common 0000000140003018 <common>"
    ];
    const valid=[header,...rows,end," Static symbols"," ignored"].join("\n");
    const x=parseMap(valid);
    if(x.publicRows!==10||x.archiveRows!==4||x.otherRows!==6||x.linkerDefinedRows!==1||x.absoluteRows!==1||x.commonRows!==1||x.uniquePairs!==3||x.members.find(v=>v.library==="libcmt.lib").publicSymbols!==2||JSON.stringify(x).includes("fake_")||JSON.stringify(x).includes("Build"))throw Error("Positive map fixture");
    const bad=["",valid.replace(header,""),valid.replace(end,""),valid.replace(header,header+"\n"+header),valid.replace("libcmt:exe_main.obj","libcmt:private file.obj"),valid.replace("window.cpp.obj","window.txt"),valid.replace(/libcmt/g,"other"),valid.replace(/thermion_win32_ui/g,"other"),[header,rows[1],end].join("\n"),valid.replace(rows[2],"broken row"),valid+"\0",valid.replace("<linker-defined>","<unknown-origin>"),valid.replace("<linker-defined>","<linker-defined> extra.obj"),valid.replace("<absolute>","<absolutex>"),valid.replace("<absolute>","<absolute> extra.obj"),valid.replace("<common>","<commox>"),valid.replace("<common>","<common> extra.obj")];
    let denied=0;
    for(const input of bad){let rejected=false;try{parseMap(input)}catch{rejected=true}if(!rejected)throw Error("Map negative fixture survived");++denied}
    return denied;
}
const denials=selfTest();
if(process.argv.length!==3)throw Error("Expected map file");
const input=process.argv[2];
if(fs.statSync(input).size>8*1024*1024)throw Error("Map file cap");
process.stdout.write(JSON.stringify({schema:2,selfTestDenials:denials,...parseMap(fs.readFileSync(input,"utf8"))}));
