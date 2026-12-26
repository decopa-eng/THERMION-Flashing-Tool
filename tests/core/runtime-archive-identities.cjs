"use strict";
// R02: candidate archive identities from pinned x64 toolchain roots and
// effective LIB directory candidates. No claim of actual linker file-open trace.
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
function chooseArchive(expected, candidates, key) {
    const seen=new Map();
    for(const value of candidates) {
        if(value===null)continue;
        const k=key(value);
        if(!seen.has(k))seen.set(k,value);
    }
    if(seen.size!==1||!seen.has(key(expected)))throw Error("Missing or ambiguous expected runtime archive");
    return seen.get(key(expected));
}
function selfTest(){
    const key=v=>v.toLowerCase();
    const x="C:/VC/lib/x64/libcmt.lib";
    if(chooseArchive(x,[null,x,x.toUpperCase()],key)!==x)throw Error("Unique archive fixture");
    let denied=0;
    for(const values of [[],[null],["D:/alternate/libcmt.lib"],[x,"D:/alternate/libcmt.lib"],["C:/VC/lib/x86/libcmt.lib"]]){
        let rejected=false;try{chooseArchive(x,values,key)}catch{rejected=true}
        if(!rejected)throw Error("Archive selection fixture survived");++denied;
    }
    return denied;
}
function requireRoot(name){
    const value=process.env[name];
    if(!value||!path.isAbsolute(value))throw Error("Missing toolchain root");
    return fs.realpathSync.native(value);
}
function identify(file){
    const fd=fs.openSync(file,"r");
    try{
        const s=fs.fstatSync(fd);
        if(!s.isFile()||s.size<8||s.size>256*1024*1024)throw Error("Archive size or type");
        const hash=crypto.createHash("sha256"),buf=Buffer.alloc(1024*1024);
        let pos=0;
        while(pos<s.size){
            const n=fs.readSync(fd,buf,0,Math.min(buf.length,s.size-pos),pos);
            if(n<=0)throw Error("Archive short read");
            if(pos===0&&(n<8||buf.subarray(0,8).toString("ascii")!=="!<arch>\n"))throw Error("Archive signature");
            hash.update(buf.subarray(0,n));pos+=n;
        }
        const end=fs.fstatSync(fd);
        if(s.size!==end.size||s.mtimeMs!==end.mtimeMs||s.ino!==end.ino)throw Error("Archive changed during read");
        return {bytes:s.size,sha256:hash.digest("hex")};
    }finally{fs.closeSync(fd)}
}
function main(){
    const selfTestDenials=selfTest();
    if(process.platform!=="win32"||process.argv.length!==3)throw Error("Expected hosted Windows build directory");
    const build=fs.realpathSync.native(process.argv[2]);
    const vc=path.join(requireRoot("VCToolsInstallDir"),"lib","x64");
    const ucrtVersion=process.env.UCRTVersion;
    if(!/^10\.0\.[0-9]+\.[0-9]+$/.test(ucrtVersion||""))throw Error("Invalid UCRT version");
    const ucrt=path.join(requireRoot("UniversalCRTSdkDir"),"Lib",ucrtVersion,"ucrt","x64");
    const lib=process.env.LIB;
    if(!lib||lib.length>32768)throw Error("Missing or excessive LIB");
    const roots=[build,...lib.split(";").filter(Boolean).map(s=>s.trim().replace(/^"(.*)"$/,"$1"))];
    if(roots.length>128||roots.some(s=>!path.isAbsolute(s)))throw Error("Unexpected LIB directory");
    const key=v=>v.toLowerCase();
    const result=[];
    for(const [name,root,family] of [["libcmt.lib",vc,"MSVC_CRT"],["libcpmt.lib",vc,"MSVC_CPP"],["libvcruntime.lib",vc,"MSVC_VCRUNTIME"],["libucrt.lib",ucrt,"WINDOWS_SDK_UCRT"]]){
        const expected=fs.realpathSync.native(path.join(root,name));
        const candidates=roots.map(dir=>{
            const file=path.join(dir,name);
            try{return fs.realpathSync.native(file)}catch(e){if(e.code==="ENOENT"||e.code==="ENOTDIR")return null;throw e}
        });
        const actual=chooseArchive(expected,candidates,key);
        result.push({name,family,architecture:"x64",uniqueResolvedCandidate:true,...identify(actual)});
    }
    return {schema:1,method:"PINNED_ROOT_AND_LIB_CANDIDATE_IDENTITY",selfTestDenials,archives:result,linkerFileOpenVerified:false};
}
try{process.stdout.write(JSON.stringify(main()))}catch{console.error("R02 archive candidate identity check failed");process.exitCode=1}
