"use strict";
// P06-05 R02: selected-member trace only, not a final linked-byte SBOM.
// No raw linker output, symbol names or full paths in the receipt.
const fs=require("node:fs");
function parseTrace(raw){
    if(typeof raw!=="string"||raw.length===0||raw.length>8*1024*1024)throw Error("Link trace size");
    const name=(v,ext)=>{
        const leaf=v.split(/[\\/]/).pop();
        if(!leaf||leaf.length>240||!(/^[A-Za-z0-9_.$@+-]+$/.test(leaf))||!ext.test(leaf))throw Error("Unrecognized link trace name");
        return leaf;
    };
    let searched=0,loaded=0,found=0,referenced=0;
    const pairs=new Map();
    for(const line of raw.split(/\r?\n/)){
        if(/^\s*Searching\s+.*\.lib:\s*$/i.test(line))++searched;
        if(/^\s*Found\b/i.test(line))++found;
        if(/^\s*Referenced in\b/i.test(line))++referenced;
        if(!/^\s*Loaded\b/i.test(line))continue;
        const match=line.match(/^\s*Loaded\s+(.+?\.lib)\((.+)\)\s*$/i);
        if(!match||++loaded>8192)throw Error("Unrecognized or excessive loaded event");
        const library=name(match[1],/\.lib$/i).toLowerCase();
        const member=name(match[2],/\.(?:obj|dll|o)$/i);
        const key=library+"|"+member;
        pairs.set(key,{library,member,events:(pairs.get(key)?.events||0)+1});
    }
    if(!searched||!loaded||!pairs.size)throw Error(`Missing linker selection evidence: searches=${searched} loads=${loaded} found=${found} referenced=${referenced} chars=${raw.length}`);
    const members=[...pairs.values()].sort((a,b)=>a.library===b.library?(a.member<b.member?-1:a.member>b.member?1:0):(a.library<b.library?-1:1));
    const archives=[...new Set(members.map(x=>x.library))];
    if(!archives.includes("thermion_win32_ui.lib")||!archives.includes("libcmt.lib"))throw Error("Expected project and static CRT selection absent");
    return {searchedEvents:searched,loadedEvents:loaded,foundEvents:found,referencedEvents:referenced,uniquePairs:members.length,archives,members};
}
function selfTest(){
    const valid=String.raw`    Searching C:\Toolchain\libcmt.lib:
        Loaded LIBCMT.lib(exe_main.obj)
    Searching D:\Build\thermion_win32_ui.lib:
        Loaded thermion_win32_ui.lib(C:\Build\window.cpp.obj)
        Loaded libcmt.lib(exe_main.obj)
        Loaded kernel32.lib(KERNEL32.dll)`;
    const result=parseTrace(valid);
    if(result.loadedEvents!==4||result.uniquePairs!==3||result.archives.length!==3||result.members.find(x=>x.library==="libcmt.lib").events!==2||JSON.stringify(result).includes("\\\\"))throw Error("Positive link trace fixture");
    let denied=0;
    for(const bad of ["",valid.split(/\r?\n/).filter(l=>!/^\s*Loaded\b/i.test(l)).join("\n"), "Searching libcmt.lib:\nLoaded libcmt.lib(exe_main.obj)",valid+"\n Loaded invalid",valid+"\n Loaded fake.lib(private file.obj)",valid+"\n Loaded fake.lib(member.txt)",valid.replace(/Searching/g,"Looked"),valid.replace(/libcmt\.lib/gi,"other.lib"),valid.replace(/thermion_win32_ui\.lib/gi,"other.lib")]){
        let rejected=false;try{parseTrace(bad)}catch{rejected=true}
        if(!rejected)throw Error("Link trace negative fixture survived");
        ++denied;
    }
    return denied;
}
const denials=selfTest();
if(process.argv.length!==3)throw Error("Expected trace file");
const input=process.argv[2];
if(fs.statSync(input).size>8*1024*1024)throw Error("Link trace file cap");
const result=parseTrace(fs.readFileSync(input,"utf8"));
process.stdout.write(JSON.stringify({schema:1,selfTestDenials:denials,...result}));
