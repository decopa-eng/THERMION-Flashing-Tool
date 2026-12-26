"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const c=read("src/composition/main.cpp"),cm=read("CMakeLists.txt"),m=read("src/composition/preview.manifest");
for(const x of c.matchAll(/^\s*#\s*include\s*<([^>]+)>/gm))if(!["thermion/ui/window.hpp","thermion/package/intake.hpp","thermion/platform/sha256.hpp","thermion/diagnostics/read_only.hpp","thermion/workflow/display_source.hpp","thread"].includes(x[1]))throw Error("M20 unauthorized include "+x[1]);
if(/ModelPolicy|Permit|erase_sector|program_page|native_port|CreateFile|SetTimer\s*\(|WinHttp|ShellExecute|CreateProcess|\.detach\s*\(|TerminateThread|thermion\/transport|thermion\/session/.test(c.replace(/\/\/[^\n]*/g,"")))throw Error("M20 authority or polling");
for(const x of ["self_test()","SetDefaultDllDirectories","LOAD_LIBRARY_SEARCH_SYSTEM32","MsgWaitForMultipleObjectsEx","MWMO_INPUTAVAILABLE","thread_.join()","stage_capture","window.finish_import","window.finish_crash","capture_crash_file","summarize_crash_dump","display_crash","worker.cancel()"])if(!c.includes(x))throw Error("M20 missing "+x);
for(const x of ["thermion_preview WIN32","MultiThreaded","/guard:cf","/DYNAMICBASE","/NXCOMPAT","/HIGHENTROPYVA"])if(!cm.includes(x))throw Error("portable build "+x);
if(!m.includes('level="asInvoker"')||!m.includes('PerMonitorV2'))throw Error("manifest");
console.log("M20_OFFLINE_COMPOSITION_BOUNDARY_PASS no device authority, no CLI/updater, event wait");
