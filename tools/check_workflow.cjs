#!/usr/bin/env node
"use strict";
// Workflow and evidence ledger shape only; never grants physical authority.
const fs=require("node:fs"),path=require("node:path");
const root=path.join(__dirname,".."),read=p=>JSON.parse(fs.readFileSync(path.join(root,p),"utf8"));
function validate(p,a,l){
 const e=[],need=(c,s)=>{if(!c)e.push(s)},eq=(x,y)=>JSON.stringify(x)===JSON.stringify(y),uniq=x=>new Set(x).size===x.length;
 const fs=new Map(a.features.map(f=>[f.id,f])),mods=new Set(a.modules.map(m=>m.id)),gs=new Set(a.gates.map(g=>g.id)),st=new Map(p.stages.map(s=>[s.id,s])),ts=new Map(p.tasks.map(t=>[t.id,t]));
 need(p.schema===1&&p.revision==="1.0"&&p.architecture.revision===a.revision&&p.architecture.schema===a.schema,"revision");
 need(p.scope.approved===69&&eq(p.scope.excluded,a.scope.excluded)&&fs.size===69,"scope");
 need(eq(p.stages.map(s=>s.id),a.delivery.stages.map(s=>s.id)),"stage identity");
 need(p.stages.every(s=>eq(s.deps,a.delivery.stages.find(x=>x.id===s.id)?.deps)&&eq(s.gates,a.delivery.stages.find(x=>x.id===s.id)?.gates)),"stage route drift");
 need(p.tasks.length===ts.size&&p.tasks.every(t=>/^P0[1-9]-\d{2}$/.test(t.id)&&t.id.startsWith(t.stage+"-")&&st.has(t.stage)),"task identity");
 const assigned=p.tasks.flatMap(t=>t.features);need(assigned.length===69&&uniq(assigned)&&assigned.every(f=>fs.has(f)),"feature coverage");
 for(const t of p.tasks){need(uniq(t.deps)&&t.deps.every(d=>ts.has(d)&&d!==t.id),"task dependency "+t.id);need(t.title&&t.work&&t.exit&&p.receipt.levels.includes(t.level)&&mods.has(t.accountable),"task contract "+t.id);need(t.modules.every(m=>mods.has(m))&&t.gates.every(g=>gs.has(g)),"task routes "+t.id);need(eq(t.modules,[...new Set(t.features.map(f=>fs.get(f)?.owner))].sort())&&eq(t.gates,[...new Set(t.features.map(f=>fs.get(f)?.gate))].sort()),"feature routes "+t.id);for(const d of t.deps){if(ts.has(d))need(ts.get(d).stage<=t.stage,"reverse dependency "+t.id)}}
 function ancestors(id,trail=new Set()){if(trail.has(id)){e.push("task cycle "+id);return new Set()}const t=ts.get(id);if(!t)return new Set();const next=new Set([...trail,id]),out=new Set(t.deps);for(const d of t.deps)for(const x of ancestors(d,next))out.add(x);return out}
 for(const t of p.tasks)ancestors(t.id);
 for(const s of p.stages){const exit=ts.get(s.exitTask);need(exit?.stage===s.id,"exit task "+s.id);const covered=ancestors(s.exitTask);need(eq(s.stageExitExclusions,s.id==="P05"?["P05-06"]:[]),"stage exclusion "+s.id);for(const t of p.tasks.filter(t=>t.stage===s.id&&t.id!==s.exitTask&&!s.stageExitExclusions.includes(t.id)))need(covered.has(t.id),"exit misses "+t.id)}
 need(ts.get("P06-04")?.deps.includes("P05-06"),"brand release bypass");
 const phys={"P07":["owner_read_only_authorization","qualified_isolation_and_safe_open"],"P08":["owner_mutation_authorization","qualified_current_isolation"],"P09":["owner_release_authorization","distribution_rights"]};
 for(const s of p.stages){need(eq(s.external,phys[s.id]||[]),"stage external "+s.id);for(const t of p.tasks.filter(t=>t.stage===s.id))need(eq(t.requiresExternal,t.id==="P09-01"?[]:s.external),"task external "+t.id);}
 need(p.tasks.filter(t=>t.stage<"P07").every(t=>["DESIGN","HOST_MODEL","WINDOWS_HOST"].includes(t.level)),"premature physical level");
 need(p.tasks.filter(t=>t.stage==="P07").every(t=>t.level==="ISOLATED_TARGET_READ_ONLY"),"P07 level");need(p.tasks.filter(t=>t.stage==="P08").every(t=>t.level==="ISOLATED_TARGET_RECOVERY"),"P08 level");need(p.tasks.filter(t=>t.stage==="P09").every(t=>t.level==="RELEASE"),"P09 level");
 const pol=p.policy;need(pol.standardFreeHostedOnly===true&&pol.paid===false&&pol.selfHosted===false&&pol.ciSyntheticOnly===true&&pol.ciDeviceAccess===false&&pol.publicVendorArtifacts===false&&pol.stageExitIsNotGateAcceptance===true&&pol.physicalSeparateAuthorization===true&&pol.noSafetyWaivers===true,"policy");
 need(eq(p.receipt.levels,a.delivery.allowedReceiptLevels)&&eq(p.acceptance.featureIds,a.features.map(f=>f.id))&&eq(p.acceptance.gateIds,a.gates.map(g=>g.id))&&p.acceptance.allFeaturesRequireEvidence===true&&p.acceptance.allGatesRequireEvidence===true&&p.acceptance.releaseRequiresOwner===true&&p.acceptance.forbidSafetyWaivers===true&&p.acceptance.terminalStage==="P09","acceptance");
 need(l.schema===1&&l.planRevision===p.revision,"ledger revision");
 const lt=new Map(l.tasks.map(t=>[t.id,t]));need(l.tasks.length===p.tasks.length&&lt.size===ts.size&&l.tasks.every(t=>ts.has(t.id)),"ledger task identity");
 const statuses=["NOT_STARTED","IN_PROGRESS","BLOCKED","PASS","FAIL"];
 function receiptValid(r,t){return r&&r.task===t.id&&r.stage===t.stage&&r.level===t.level&&/^[0-9a-f]{40}$/.test(r.commit)&&/^[0-9a-f]{64}$/.test(r.artifactDigest)&&p.receipt.fields.every(k=>typeof r[k]==="string"&&r[k].trim().length>0)&&p.receipt.results.includes(r.result)&&/^evidence\/[A-Za-z0-9_./-]+\.json$/.test(r.evidencePath)&&!r.evidencePath.includes("..")}
 function stagePassed(id){return lt.get(st.get(id)?.exitTask)?.status==="PASS"}
 const ext=new Set(l.external.filter(x=>x&&x.status==="RECORDED"&&typeof x.evidencePath==="string"&&/^evidence\/[A-Za-z0-9_./-]+\.json$/.test(x.evidencePath)&&!x.evidencePath.includes("..")).map(x=>x.id));need(l.external.every(x=>ext.has(x.id)&&Object.values(phys).flat().includes(x.id))&&uniq(l.external.map(x=>x.id)),"external ledger shape");
 function ready(t){return t.deps.every(d=>lt.get(d)?.status==="PASS")&&st.get(t.stage)?.deps.every(stagePassed)&&t.requiresExternal.every(x=>ext.has(x))}
 for(const x of l.tasks){const t=ts.get(x.id);if(!t)continue;need(statuses.includes(x.status)&&Array.isArray(x.receipts)&&Array.isArray(x.blockers),"ledger status "+x.id);need(x.receipts.every(r=>receiptValid(r,t)),"receipt shape "+x.id);if(x.status==="PASS")need(ready(t)&&x.receipts.at(-1)?.result==="PASS"&&x.blockers.length===0,"premature PASS "+x.id);if(x.status==="IN_PROGRESS")need(ready(t),"premature start "+x.id);if(x.status==="BLOCKED")need(x.blockers.length>0&&x.blockers.every(b=>typeof b==="string"&&b.trim().length>0),"missing blocker "+x.id);if(x.status==="FAIL")need(x.receipts.at(-1)?.result==="FAIL","missing failure receipt "+x.id)}
 const allTaskReceipts=l.tasks.flatMap(x=>x.receipts),byEvidence=new Map(allTaskReceipts.map(r=>[r.evidencePath,r]));need(byEvidence.size===allTaskReceipts.length,"duplicate evidence path");
 const featureRoutes=p.acceptance.featureRoutes,gateRoutes=p.acceptance.gateRoutes;
 need(eq(featureRoutes.map(r=>r.id),p.acceptance.featureIds)&&eq(gateRoutes.map(r=>r.id),p.acceptance.gateIds),"acceptance trace identities");
 for(const r of featureRoutes){need(ts.get(r.primary)?.features.includes(r.id)&&uniq(r.supplementary)&&r.supplementary.includes("P09-01")&&r.supplementary.every(id=>ts.has(id)),"feature acceptance trace "+r.id);}
 for(const r of gateRoutes){need(uniq(r.required)&&r.required.includes("P09-01")&&r.required.every(id=>ts.has(id)),"gate acceptance trace "+r.id);}
 function reviewLedger(rows,ids,label){need(rows.length===ids.length&&uniq(rows.map(r=>r.id))&&rows.every(r=>ids.includes(r.id)),label+" identity");for(const r of rows){need((label==="feature"?["PLANNED","PARTIAL","PASS","BLOCKED"]:["OPEN","PARTIAL","PASS","BLOCKED"]).includes(r.status)&&Array.isArray(r.receipts)&&uniq(r.receipts),label+" status");
 const refs=r.receipts.map(path=>byEvidence.get(path));need(refs.every(Boolean),label+" unknown evidence "+r.id);
 if(r.status==="PASS"){const trace=(label==="feature"?featureRoutes:gateRoutes).find(x=>x.id===r.id);const required=trace?(label==="feature"?[trace.primary,...trace.supplementary]:trace.required):[];need(stagePassed("P09")&&required.length>0&&required.every(id=>lt.get(id)?.status==="PASS"&&refs.some(x=>x&&x.task===id&&x.result==="PASS"&&lt.get(id)?.receipts.at(-1)?.evidencePath===x.evidencePath)),label+" premature acceptance "+r.id);}}}
 reviewLedger(l.features,p.acceptance.featureIds,"feature");reviewLedger(l.gates,p.acceptance.gateIds,"gate");
 need(["NOT_ACCEPTED","ACCEPTED"].includes(l.release),"release status");
 if(l.release==="ACCEPTED"||stagePassed("P09"))need(l.release==="ACCEPTED"&&stagePassed("P09")&&l.features.every(f=>f.status==="PASS")&&l.gates.every(g=>g.status==="PASS")&&phys.P09.every(x=>ext.has(x)),"premature or non-atomic release");
 const available=p.tasks.filter(t=>["NOT_STARTED","IN_PROGRESS","FAIL"].includes(lt.get(t.id)?.status)&&ready(t)).sort((x,y)=>x.id.localeCompare(y.id));
 need(l.taskNext===(available[0]?.id||null)&&l.stageNext===(available[0]?.stage||null),"next action mismatch");
 return {errors:e,tasks:p.tasks.length,features:assigned.length,stages:p.stages.length,edges:p.tasks.reduce((n,t)=>n+t.deps.length,0),next:available[0]?.id||null};
}
const mutations=[
["missing feature",(p,a,l)=>p.tasks.find(t=>t.features.length).features.pop()],
["duplicate feature",(p,a,l)=>p.tasks.find(t=>t.features.length).features.push(p.tasks.find(t=>t.features.length).features[0])],
["excluded feature",(p,a,l)=>p.tasks.find(t=>t.features.length).features[0]="F025"],
["incorrect module",(p,a,l)=>p.tasks.find(t=>t.features.length).modules=["M99"]],
["incorrect gate",(p,a,l)=>p.tasks.find(t=>t.features.length).gates=["A99"]],
["duplicate task",(p,a,l)=>p.tasks[1].id=p.tasks[0].id],
["missing dependency",(p,a,l)=>p.tasks[1].deps=["P01-99"]],
["task cycle",(p,a,l)=>p.tasks[0].deps=[p.tasks[1].id]],
["stage dependency removal",(p,a,l)=>p.stages[7].deps=[]],
["stage exit incomplete",(p,a,l)=>p.tasks.find(t=>t.id==="P01-07").deps=["P01-01"]],
["brand bypass",(p,a,l)=>p.tasks.find(t=>t.id==="P06-04").deps=["P06-01","P06-02"]],
["unapproved exclusion",(p,a,l)=>p.stages[0].stageExitExclusions=["P01-02"]],
["physical permission missing",(p,a,l)=>p.stages[7].external=[]],
["physical task permission missing",(p,a,l)=>p.tasks.find(t=>t.id==="P08-02").requiresExternal=[]],
["physical early",(p,a,l)=>p.tasks[0].level="ISOLATED_TARGET_RECOVERY"],
["read-only promoted",(p,a,l)=>p.tasks.find(t=>t.id==="P07-02").level="ISOLATED_TARGET_RECOVERY"],
["paid runner",(p,a,l)=>p.policy.paid=true],
["self hosted",(p,a,l)=>p.policy.selfHosted=true],
["CI hardware",(p,a,l)=>p.policy.ciDeviceAccess=true],
["private artifact",(p,a,l)=>p.policy.publicVendorArtifacts=true],
["waive safety",(p,a,l)=>p.policy.noSafetyWaivers=false],
["gate removed",(p,a,l)=>p.acceptance.gateIds.pop()],
["premature task pass",(p,a,l)=>l.tasks[0].status="PASS"],
["premature task start",(p,a,l)=>l.tasks.find(t=>t.id==="P08-02").status="IN_PROGRESS"],
["fake gate pass",(p,a,l)=>l.gates[0].status="PASS"],
["fake feature pass",(p,a,l)=>l.features[0].status="PASS"],
["fake release",(p,a,l)=>l.release="ACCEPTED"],
["wrong next",(p,a,l)=>l.taskNext="P08-02"],
["unexplained block",(p,a,l)=>l.tasks[0].status="BLOCKED"],
["unrecorded failure",(p,a,l)=>l.tasks[0].status="FAIL"],
["ledger omission",(p,a,l)=>l.tasks.pop()],
["fake external authority",(p,a,l)=>l.external.push({id:"owner_mutation_authorization",status:"RECORDED",evidencePath:"../../bad.json"})],
["missing accountable",(p,a,l)=>p.tasks[0].accountable="M99"],
["feature acceptance route missing",(p,a,l)=>p.acceptance.featureRoutes.pop()],
["gate acceptance route missing",(p,a,l)=>p.acceptance.gateRoutes.pop()],
["wrong primary acceptance route",(p,a,l)=>p.acceptance.featureRoutes[0].primary="P01-01"],
["release audit approval bypass",(p,a,l)=>p.tasks.find(t=>t.id==="P09-02").requiresExternal=[]],
["unknown acceptance evidence",(p,a,l)=>{l.features[0].status="PARTIAL";l.features[0].receipts=["evidence/nonexistent.json"]}],
["old success masks latest failure",(p,a,l)=>{const t=p.tasks[0],x=l.tasks[0];const r={task:t.id,stage:t.stage,level:t.level,commit:"a".repeat(40),profile:"synthetic",fixture:"synthetic",expected:"ok",observed:"ok",result:"PASS",limitations:"fixture",artifactDigest:"b".repeat(64),evidencePath:"evidence/a.json"};x.status="PASS";x.receipts=[r,{...r,result:"FAIL",observed:"fail",evidencePath:"evidence/b.json"}];l.taskNext="P01-02"}]
];
const plan=read("docs/WORKFLOW.json"),arch=read("docs/ARCHITECTURE.json"),ledger=read("docs/PROGRESS.json");
// Pin the exact architecture blob referenced by the workflow; graph changes require reviewed workflow revision.
const crypto=require("node:crypto"),bytes=fs.readFileSync(path.join(root,"docs/ARCHITECTURE.json"));
const actualBlob=crypto.createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex");
const result=validate(plan,arch,ledger);if(actualBlob!==plan.architecture.blob)result.errors.push("architecture blob drift");
// Negative fixtures run on the immutable initial plan/ledger identity reconstructed independently of live progress.
const pristine={schema:1,planRevision:plan.revision,stageNext:"P01",taskNext:"P01-01",tasks:plan.tasks.map(t=>({id:t.id,status:"NOT_STARTED",receipts:[],blockers:[]})),features:arch.features.map(f=>({id:f.id,status:"PLANNED",receipts:[]})),gates:arch.gates.map(g=>({id:g.id,status:"OPEN",receipts:[]})),external:[],release:"NOT_ACCEPTED"};
const negative=mutations.map(([name,fn])=>{const [p,a,l]=[plan,arch,pristine].map(x=>JSON.parse(JSON.stringify(x)));fn(p,a,l);return {name,rejected:validate(p,a,l).errors.length>0}});
// Evidence records must exist and match exact ledger content. This does not prove artifact authenticity or authorization.
function stable(x){if(Array.isArray(x))return x.map(stable);if(x!==null&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,stable(x[k])]));return x;}
for(const r of [...ledger.tasks.flatMap(t=>t.receipts),...ledger.external]){try{
 const full=path.resolve(root,r.evidencePath);if(!full.startsWith(path.join(root,"evidence")+path.sep)||!fs.lstatSync(full).isFile()||fs.realpathSync(full)!==full)throw Error("unsafe evidence path");
 const value=JSON.parse(fs.readFileSync(full,"utf8"));if(JSON.stringify(stable(value))!==JSON.stringify(stable(r)))throw Error("receipt payload mismatch");
 }catch(err){result.errors.push("invalid evidence file "+r.evidencePath+": "+err.message);}}

console.log(JSON.stringify({scope:"WORKFLOW_MODEL_ONLY",...result,negative},null,2));if(result.errors.length||negative.some(x=>!x.rejected))process.exitCode=1;
