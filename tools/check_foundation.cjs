"use strict";
// CMake file API codemodel, actual configured targets and source memberships.
// Scoped to P02; later stages extend inventory deliberately.
const fs=require("node:fs"),path=require("node:path"),root=path.resolve(__dirname,"..");
const arch=JSON.parse(fs.readFileSync(path.join(root,"docs/ARCHITECTURE.json"),"utf8"));
const mapping={composition_worker_tests:"T02",thermion_preview:"M20",intake_tests:"T02",thermion_win32_ui:"M19",win32_ui_tests:"T02",thermion_presentation:"M18",presentation_tests:"T02",thermion_reporting:"M16",reporting_tests:"T02",read_only_tests:"T02",thermion_workflow:"M17",workflow_tests:"T02",thermion_executor:"M14",executor_tests:"T02",thermion_verification:"M12",verification_tests:"T02",thermion_journal:"M13",journal_tests:"T02",thermion_backup:"M11",backup_tests:"T02",thermion_digest:"M02",thermion_package:"M06",package_tests:"T02",optimization_tests:"T02",thermion_rom:"M07",rom_tests:"T02",thermion_diagnostics:"M15",diagnostics_tests:"T02",thermion_session:"M08",session_tests:"T02",thermion_transport:"M04",transport_tests:"T02",thermion_discovery:"M03",thermion_platform:"M02",discovery_tests:"T02",thermion_image:"M05",thermion_planner:"M10",thermion_policy:"M09",
    thermion_simulation:"T01",foundation_tests:"T02",core_tests:"T02",inspector_tests:"T02",
    planner_tests:"T02",simulation_tests:"T02",policy_tests:"T02"};
const prod=["thermion_presentation","thermion_reporting","thermion_workflow","thermion_executor","thermion_verification","thermion_journal","thermion_backup","thermion_digest","thermion_package","thermion_rom","thermion_diagnostics","thermion_session","thermion_transport","thermion_image","thermion_planner","thermion_policy","thermion_discovery",...(process.platform==="win32"?["thermion_platform","thermion_win32_ui","thermion_preview"]:[])];
const test=["thermion_simulation","core_tests","inspector_tests","planner_tests","simulation_tests","policy_tests","foundation_tests","discovery_tests","transport_tests","session_tests","diagnostics_tests","rom_tests","optimization_tests","package_tests","backup_tests","journal_tests","verification_tests","executor_tests","workflow_tests","read_only_tests","reporting_tests","presentation_tests",...(process.platform==="win32"?["win32_ui_tests","intake_tests","composition_worker_tests"]:[])];
const findModule=id=>arch.modules.find(m=>m.id===id);
function reachable(id){
    const seen=new Set();function walk(x){for(const d of findModule(x).deps)if(!seen.has(d)){seen.add(d);walk(d);}}
    walk(id);return seen;
}
function validate(rows,enabled){
    const expected=[...prod,...(enabled?test:[])].sort();
    if(JSON.stringify(rows.map(r=>r.name).sort())!==JSON.stringify(expected))throw Error("configured target inventory");
    for(const row of rows){
        const mid=mapping[row.name],mod=findModule(mid),allowed=reachable(mid);
        if(new Set(row.deps).size!==row.deps.length||row.deps.includes(row.name))throw Error("invalid dependency identity");
        if(!mod)throw Error("unknown target");
        for(const dep of row.deps){
            const did=mapping[dep];
            // CMake codemodel may include transitive link targets, so do not
            // infer direct source authority from their presence.
            if(!did||(!allowed.has(did)&&did!==mid))throw Error("dependency "+row.name+" -> "+dep);
            if(mod.profile==="production"&&findModule(did).profile!=="production")throw Error("production to test link");
        }
        const prefix=mod.profile==="production"?"src/"+mod.name+"/":row.name==="thermion_simulation"?"tests/simulation/":"tests/";
        const actual=row.sources.filter(x=>/\.(cpp|c|hpp|h)$/i.test(x));
        if(!actual.length||actual.some(x=>!x.startsWith(prefix)))throw Error("source membership "+row.name);
        if(mod.profile==="production"){
            for(const inc of row.includes){
                if(inc.startsWith("tests/"))throw Error("test include");
                if(mid!=="M14"&&inc==="src/flash_executor")throw Error("private mutation include");
                if(mid!=="M07"&&inc==="src/flash_protocol")throw Error("private ROM include");
                if(inc.startsWith("src/")){
                    const name=inc.split("/")[1],im=arch.modules.find(x=>x.name===name);
                    if(!im||(im.id!==mid&&!allowed.has(im.id)))throw Error("undeclared include "+inc);
                }
            }
        }
    }
}
const dir=path.resolve(process.argv[2]||""),enabled=process.argv[3]==="ON";
if(!["ON","OFF"].includes(process.argv[3]))throw Error("usage: build-directory ON|OFF");
const reply=path.join(dir,".cmake","api","v1","reply");
const indexes=fs.readdirSync(reply).filter(x=>/^index-.*\.json$/.test(x)).sort();
if(!indexes.length)throw Error("missing codemodel");
const read=f=>JSON.parse(fs.readFileSync(path.join(reply,f),"utf8"));
const index=read(indexes.at(-1)),model=read(index.reply["codemodel-v2"].jsonFile);
const configs=model.configurations;if(configs.length!==1)throw Error("single-config expected");
const targets=configs[0].targets,ids=new Map(targets.map(t=>[t.id,t.name]));
const normal=p=>p.replaceAll("\\","/");
const relative=p=>normal(path.relative(root,path.resolve(root,p)));
const rows=[];
for(const t of targets){
    const d=read(t.jsonFile);
    if(d.type==="UTILITY")continue;
    rows.push({name:t.name,deps:(d.dependencies||[]).map(x=>ids.get(x.id)||x.id),
        sources:(d.sources||[]).map(x=>relative(x.path)),
        includes:(d.compileGroups||[]).flatMap(g=>(g.includes||[]).map(x=>relative(x.path)))});
}
validate(rows,enabled);
let rejected=0;function mutant(change){const clone=JSON.parse(JSON.stringify(rows));change(clone);try{validate(clone,enabled);}catch{++rejected;return;}throw Error("mutation survived");}
mutant(r=>r.pop());
mutant(r=>r.find(x=>x.name==="thermion_image").deps.push("thermion_image"));
mutant(r=>r.find(x=>x.name==="thermion_image").deps.push("thermion_policy"));
mutant(r=>r.find(x=>x.name==="thermion_image").sources.push("tests/simulation/simulator.cpp"));
mutant(r=>r.find(x=>x.name==="thermion_image").includes.push("tests/simulation/include"));
mutant(r=>r.find(x=>x.name==="thermion_image").includes.push("src/recovery_planner/include"));
mutant(r=>r.push({name:"unexpected_target",deps:[],sources:[],includes:[]}));
mutant(r=>r.find(x=>x.name==="thermion_workflow").includes.push("src/flash_executor"));
mutant(r=>r.find(x=>x.name==="thermion_workflow").includes.push("src/flash_protocol"));
mutant(r=>r.find(x=>x.name==="thermion_workflow").sources.push("src/flash_executor/executor.cpp"));
if(process.platform==="win32")mutant(r=>r.find(x=>x.name==="thermion_win32_ui").sources.push("src/flash_executor/executor.cpp"));
if(process.platform==="win32")mutant(r=>r.find(x=>x.name==="thermion_preview").includes.push("src/flash_executor"));
if(enabled)mutant(r=>r.find(x=>x.name==="thermion_policy").deps.push("thermion_simulation"));
console.log("HOST_GRAPH_PASS "+(enabled?"ON":"OFF")+" targets="+rows.length+" mutants="+rejected);
