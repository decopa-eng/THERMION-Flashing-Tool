"use strict";
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,".."),read=p=>fs.readFileSync(path.join(root,p),"utf8");
const c=read("src/composition/main.cpp"),cm=read("CMakeLists.txt"),m=read("src/composition/preview.manifest");
for(const x of c.matchAll(/^\s*#\s*include\s*<([^>]+)>/gm))if(!["thermion/ui/window.hpp","thermion/package/intake.hpp","thermion/platform/sha256.hpp","thermion/diagnostics/read_only.hpp","thermion/workflow/display_source.hpp","thread"].includes(x[1]))throw Error("M20 unauthorized include "+x[1]);
if(/ModelPolicy|Permit|erase_sector|program_page|native_port|CreateFile|SetTimer\s*\(|WinHttp|ShellExecute|CreateProcess|\.detach\s*\(|TerminateThread|thermion\/transport|thermion\/session/.test(c.replace(/\/\/[^\n]*/g,"")))throw Error("M20 authority or polling");
for(const x of ["self_test()","SetDefaultDllDirectories","LOAD_LIBRARY_SEARCH_SYSTEM32","MsgWaitForMultipleObjectsEx","MWMO_INPUTAVAILABLE","thread_.join()","stage_capture","window.finish_import","window.finish_crash","capture_crash_file","summarize_crash_dump","display_crash","worker.discard()"])if(!c.includes(x))throw Error("M20 missing "+x);
// Bounded structural regression: all active-loop exits must pass the discard
// path, which cancels/joins before the local Window destructor can run.
function shutdownShape(s){
 const body=s.slice(s.indexOf("bool quit=false;"),s.indexOf("int WINAPI wWinMain"));
 const discard=s.match(/void discard\(\)noexcept\{([\s\S]*?)\n    \}/)?.[1]??"";
 return /cancel\(\);if\(thread_\.joinable\(\)\)thread_\.join\(\);\s*source_\.reset\(\);ticket_=0;crash_=false;/.test(discard)&&
   !/finish_import|finish_crash|\.detach\s*\(/.test(discard)&&
   (body.match(/return\b/g)??[]).length===1&&
   body.includes("if(ready==WAIT_FAILED){exit_code=5;break;}")&&
   body.includes("if(wait==WAIT_FAILED){exit_code=5;break;}")&&
   /worker\.discard\(\);\s*return exit_code;/.test(body);
}
if(!shutdownShape(c))throw Error("M20 shutdown ordering");
for(const [from,to] of [
 ["if(wait==WAIT_FAILED){exit_code=5;break;}","if(wait==WAIT_FAILED)return 5;"],
 ["if(ready==WAIT_FAILED){exit_code=5;break;}","if(ready==WAIT_FAILED)return 5;"],
 ["worker.discard();","worker.cancel();"],
 ["cancel();if(thread_.joinable())thread_.join();","cancel();"],
 ["source_.reset();ticket_=0;crash_=false;","window.finish_crash(ticket_,crash_result_);source_.reset();ticket_=0;crash_=false;"]
]){
 const mutant=c.replace(from,to);
 if(mutant===c||shutdownShape(mutant))throw Error("M20 shutdown negative fixture");
}
console.log("M20_SHUTDOWN_SHAPE_PASS negative=5 (structural only)");
for(const x of ["thermion_preview WIN32","MultiThreaded","/guard:cf","/DYNAMICBASE","/NXCOMPAT","/HIGHENTROPYVA"])if(!cm.includes(x))throw Error("portable build "+x);
if(!m.includes('level="asInvoker"')||!m.includes('PerMonitorV2'))throw Error("manifest");
const fixture=read("tests/composition/worker_tests.cpp");
if(!fixture.includes('#include "../../src/composition/main.cpp"')||
   !cm.includes("add_executable(composition_worker_tests tests/composition/worker_tests.cpp")||
   cm.indexOf("add_executable(composition_worker_tests")<cm.indexOf("if(BUILD_TESTING)")||
   c.includes("worker_tests")||c.includes("BUILD_TESTING"))throw Error("M20 isolated fixture boundary");
console.log("M20_OFFLINE_COMPOSITION_BOUNDARY_PASS no device authority, no CLI/updater, event wait");
