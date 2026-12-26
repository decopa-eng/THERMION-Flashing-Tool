#!/usr/bin/env node
"use strict";
// Workflow and evidence ledger shape only; never grants physical authority.
const fs=require("node:fs"),path=require("node:path");
const root=path.join(__dirname,".."),read=p=>JSON.parse(fs.readFileSync(path.join(root,p),"utf8"));
function validate(p,a,l){
 const e=[],need=(c,s)=>{if(!c)e.push(s)},eq=(x,y)=>JSON.stringify(x)===JSON.stringify(y),uniq=x=>new Set(x).size===x.length;
 const fs=new Map(a.features.map(f=>[f.id,f])),mods=new Set(a.modules.map(m=>m.id)),gs=new Set(a.gates.map(g=>g.id)),st=new Map(p.stages.map(s=>[s.id,s])),ts=new Map(p.tasks.map(t=>[t.id,t]));
 need(p.schema===1&&p.revision==="1.3"&&p.architecture.revision===a.revision&&p.architecture.schema===a.schema,"revision");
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
 const statuses=["NOT_STARTED","IN_PROGRESS","BLOCKED","PASS","FAIL","INVALIDATED"];
 function receiptValid(r,t){return r&&r.task===t.id&&r.stage===t.stage&&r.level===t.level&&/^[0-9a-f]{40}$/.test(r.commit)&&/^[0-9a-f]{64}$/.test(r.artifactDigest)&&p.receipt.fields.filter(k=>!["dependencyEvidence","externalEvidence","featureClaims","gateClaims"].includes(k)).every(k=>typeof r[k]==="string"&&r[k].trim().length>0)&&["dependencyEvidence","externalEvidence","featureClaims","gateClaims"].every(k=>Array.isArray(r[k])&&uniq(r[k])&&r[k].every(v=>typeof v==="string"&&v.length>0))&&p.receipt.results.includes(r.result)&&/^evidence\/[A-Za-z0-9_./-]+\.json$/.test(r.evidencePath)&&!r.evidencePath.includes("..")}
 function stagePassed(id){return lt.get(st.get(id)?.exitTask)?.status==="PASS"}
 const validPath=x=>typeof x==="string"&&/^evidence\/[A-Za-z0-9_./-]+\.json$/.test(x)&&!x.includes("..");
 const latestExt=new Map(),historyExt=new Map();
 for(const x of l.external){const prev=latestExt.get(x.id);need(Object.values(phys).flat().includes(x.id)&&["RECORDED","REVOKED"].includes(x.status)&&validPath(x.evidencePath)&&typeof x.scope==="string"&&x.scope.trim().length>0&&Number.isSafeInteger(x.sequence)&&x.sequence===(prev?.sequence||0)+1&&!historyExt.has(x.evidencePath),"external ledger shape");latestExt.set(x.id,x);historyExt.set(x.evidencePath,x)}
 const ext=new Set([...latestExt.values()].filter(x=>x.status==="RECORDED").map(x=>x.id));
 function prerequisiteIds(t){return [...new Set([...t.deps,...st.get(t.stage).deps.map(id=>st.get(id).exitTask)])].sort()}
 function depsPassed(t){return prerequisiteIds(t).every(id=>lt.get(id)?.status==="PASS")}
 function currentDeps(t){return prerequisiteIds(t).map(id=>lt.get(id)?.receipts.at(-1)?.evidencePath).filter(Boolean).sort()}
 function ready(t){return depsPassed(t)&&t.requiresExternal.every(x=>ext.has(x))}
 function historicalExternal(r,t){return r.externalEvidence.length===t.requiresExternal.length&&t.requiresExternal.every(id=>r.externalEvidence.some(path=>{const x=historyExt.get(path);return x?.id===id&&x.status==="RECORDED"}))}
 for(const x of l.tasks){const t=ts.get(x.id);if(!t)continue;need(statuses.includes(x.status)&&Array.isArray(x.receipts)&&Array.isArray(x.blockers),"ledger status "+x.id);need(x.receipts.every(r=>receiptValid(r,t)),"receipt shape "+x.id);
 const last=x.receipts.at(-1);
 if(x.status==="PASS")need(depsPassed(t)&&last?.result==="PASS"&&x.blockers.length===0&&Array.isArray(last.dependencyEvidence)&&eq([...last.dependencyEvidence].sort(),currentDeps(t))&&Array.isArray(last.externalEvidence)&&historicalExternal(last,t),"premature or stale PASS "+x.id);
 if(x.status==="IN_PROGRESS")need(ready(t),"premature start "+x.id);
 if(["BLOCKED","INVALIDATED"].includes(x.status))need(x.blockers.length>0&&x.blockers.every(b=>typeof b==="string"&&b.trim().length>0),"missing blocker "+x.id);
 if(x.status==="INVALIDATED")need(x.receipts.some(r=>r.result==="PASS"),"invalidated without prior PASS "+x.id);
 if(x.status==="NOT_STARTED")need(x.receipts.length===0&&x.blockers.length===0,"not started with history "+x.id);
 if(x.status==="FAIL")need(last?.result==="FAIL","missing failure receipt "+x.id)}
 const allTaskReceipts=l.tasks.flatMap(x=>x.receipts),byEvidence=new Map(allTaskReceipts.map(r=>[r.evidencePath,r]));need(byEvidence.size===allTaskReceipts.length&&[...historyExt.keys()].every(path=>!byEvidence.has(path)),"duplicate evidence path");
 const featureRoutes=p.acceptance.featureRoutes,gateRoutes=p.acceptance.gateRoutes;
 need(eq(featureRoutes.map(r=>r.id),p.acceptance.featureIds)&&eq(gateRoutes.map(r=>r.id),p.acceptance.gateIds),"acceptance trace identities");
 for(const r of featureRoutes){need(ts.get(r.primary)?.features.includes(r.id)&&uniq(r.supplementary)&&r.supplementary.includes("P09-01")&&r.supplementary.every(id=>ts.has(id)),"feature acceptance trace "+r.id);}
 for(const r of gateRoutes){need(uniq(r.required)&&r.required.includes("P09-01")&&r.required.every(id=>ts.has(id)),"gate acceptance trace "+r.id);}
 // Preserve exact required routes, independently pinned from reviewed plan. Alter only in a reviewed workflow revision.
 const expectedRoutes={"features":[{"id":"F001","primary":"P03-01","supplementary":["P09-01","P07-02"]},{"id":"F002","primary":"P03-01","supplementary":["P09-01","P07-02"]},{"id":"F003","primary":"P03-03","supplementary":["P09-01","P07-02"]},{"id":"F004","primary":"P04-02","supplementary":["P09-01","P07-02"]},{"id":"F005","primary":"P03-04","supplementary":["P09-01","P07-02"]},{"id":"F006","primary":"P03-03","supplementary":["P09-01","P07-02"]},{"id":"F007","primary":"P04-04","supplementary":["P09-01","P07-02"]},{"id":"F008","primary":"P05-01","supplementary":["P09-01","P07-02"]},{"id":"F009","primary":"P05-01","supplementary":["P09-01","P07-02"]},{"id":"F010","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F011","primary":"P04-09","supplementary":["P09-01","P08-04"]},{"id":"F012","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F013","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F014","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F015","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F016","primary":"P04-09","supplementary":["P09-01","P08-04"]},{"id":"F017","primary":"P04-08","supplementary":["P09-01","P08-04"]},{"id":"F018","primary":"P04-09","supplementary":["P09-01","P08-04"]},{"id":"F019","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F020","primary":"P04-02","supplementary":["P09-01","P07-02","P08-02"]},{"id":"F021","primary":"P04-02","supplementary":["P09-01","P07-02","P08-02"]},{"id":"F022","primary":"P04-05","supplementary":["P09-01","P07-02","P08-04"]},{"id":"F023","primary":"P04-05","supplementary":["P09-01","P07-02"]},{"id":"F024","primary":"P04-05","supplementary":["P09-01","P08-04"]},{"id":"F026","primary":"P04-05","supplementary":["P09-01","P08-04"]},{"id":"F027","primary":"P05-01","supplementary":["P09-01"]},{"id":"F028","primary":"P02-02","supplementary":["P09-01"]},{"id":"F029","primary":"P02-02","supplementary":["P09-01"]},{"id":"F030","primary":"P04-03","supplementary":["P09-01"]},{"id":"F031","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F032","primary":"P04-04","supplementary":["P09-01","P07-02"]},{"id":"F033","primary":"P04-09","supplementary":["P09-01","P08-04"]},{"id":"F034","primary":"P04-07","supplementary":["P09-01","P08-04"]},{"id":"F035","primary":"P02-03","supplementary":["P09-01","P08-04"]},{"id":"F036","primary":"P04-03","supplementary":["P09-01"]},{"id":"F037","primary":"P04-09","supplementary":["P09-01","P08-04","P08-03"]},{"id":"F038","primary":"P02-03","supplementary":["P09-01"]},{"id":"F039","primary":"P03-03","supplementary":["P09-01","P07-02"]},{"id":"F040","primary":"P04-06","supplementary":["P09-01","P08-04"]},{"id":"F041","primary":"P04-04","supplementary":["P09-01","P07-02"]},{"id":"F042","primary":"P05-01","supplementary":["P09-01","P07-02"]},{"id":"F043","primary":"P05-01","supplementary":["P09-01"]},{"id":"F044","primary":"P05-01","supplementary":["P09-01"]},{"id":"F045","primary":"P05-01","supplementary":["P09-01"]},{"id":"F046","primary":"P05-01","supplementary":["P09-01"]},{"id":"F047","primary":"P05-01","supplementary":["P09-01"]},{"id":"F048","primary":"P02-02","supplementary":["P09-01"]},{"id":"F049","primary":"P05-02","supplementary":["P09-01"]},{"id":"F050","primary":"P05-02","supplementary":["P09-01"]},{"id":"F051","primary":"P05-03","supplementary":["P09-01"]},{"id":"F052","primary":"P05-03","supplementary":["P09-01"]},{"id":"F053","primary":"P05-03","supplementary":["P09-01"]},{"id":"F054","primary":"P05-03","supplementary":["P09-01"]},{"id":"F055","primary":"P05-03","supplementary":["P09-01"]},{"id":"F056","primary":"P05-03","supplementary":["P09-01"]},{"id":"F057","primary":"P05-05","supplementary":["P09-01"]},{"id":"F058","primary":"P05-04","supplementary":["P09-01"]},{"id":"F059","primary":"P05-04","supplementary":["P09-01"]},{"id":"F060","primary":"P05-04","supplementary":["P09-01"]},{"id":"F061","primary":"P05-02","supplementary":["P09-01"]},{"id":"F062","primary":"P05-03","supplementary":["P09-01"]},{"id":"F063","primary":"P06-01","supplementary":["P09-01"]},{"id":"F064","primary":"P06-01","supplementary":["P09-01"]},{"id":"F065","primary":"P06-01","supplementary":["P09-01"]},{"id":"F067","primary":"P02-04","supplementary":["P09-01"]},{"id":"F068","primary":"P02-04","supplementary":["P09-01"]},{"id":"F069","primary":"P06-02","supplementary":["P09-01"]},{"id":"F070","primary":"P06-03","supplementary":["P09-01"]},{"id":"F071","primary":"P06-01","supplementary":["P09-01"]}],"gates":[{"id":"A01","required":["P09-01","P03-04","P07-02"]},{"id":"A02","required":["P09-01","P03-03","P07-02"]},{"id":"A03","required":["P09-01","P04-04","P07-03","P08-01"]},{"id":"A04","required":["P09-01","P04-05","P08-01"]},{"id":"A05","required":["P09-01","P04-10","P07-02"]},{"id":"A06","required":["P09-01","P02-02","P05-01"]},{"id":"A07","required":["P09-01","P02-03","P08-02"]},{"id":"A08","required":["P09-01","P04-08","P08-04"]},{"id":"A09","required":["P09-01","P04-07","P08-04","P08-03"]},{"id":"A10","required":["P09-01","P05-02","P05-07"]},{"id":"A11","required":["P09-01","P05-07","P05-06"]},{"id":"A12","required":["P09-01","P06-05","P09-02"]},{"id":"A13","required":["P09-01","P02-06","P04-10"]}]};
 need(eq(featureRoutes,expectedRoutes.features)&&eq(gateRoutes,expectedRoutes.gates),"acceptance route drift");
 for(const x of l.tasks)for(const r of x.receipts){const t=ts.get(x.id);if(!t||!receiptValid(r,t))continue;
 const ids=r.dependencyEvidence.map(path=>byEvidence.get(path)?.task);
 need(ids.every(id=>prerequisiteIds(t).includes(id))&&uniq(ids),"receipt prerequisite identity "+x.id);
 if(r.result==="PASS")need(eq([...ids].sort(),prerequisiteIds(t))&&r.dependencyEvidence.every(path=>byEvidence.get(path)?.result==="PASS")&&historicalExternal(r,t),"receipt historical prerequisites "+x.id);
 need(r.featureClaims.every(id=>featureRoutes.some(f=>f.id===id&&(f.primary===x.id||f.supplementary.includes(x.id))))&&r.gateClaims.every(id=>gateRoutes.some(g=>g.id===id&&g.required.includes(x.id))),"receipt claim scope "+x.id);
 if(r.result!=="PASS")need(!r.featureClaims.length&&!r.gateClaims.length,"failed receipt claims "+x.id);
 }
 function reviewLedger(rows,ids,label){need(rows.length===ids.length&&uniq(rows.map(r=>r.id))&&rows.every(r=>ids.includes(r.id)),label+" identity");for(const r of rows){need((label==="feature"?["PLANNED","PARTIAL","PASS","BLOCKED"]:["OPEN","PARTIAL","PASS","BLOCKED"]).includes(r.status)&&Array.isArray(r.receipts)&&uniq(r.receipts),label+" status");
 const refs=r.receipts.map(path=>byEvidence.get(path));need(refs.every(Boolean),label+" unknown evidence "+r.id);
 if(r.status==="PASS"){const trace=(label==="feature"?featureRoutes:gateRoutes).find(x=>x.id===r.id);const required=trace?(label==="feature"?[trace.primary,...trace.supplementary]:trace.required):[];need(stagePassed("P09")&&required.length>0&&required.every(id=>lt.get(id)?.status==="PASS"&&refs.some(x=>x&&x.task===id&&x.result==="PASS"&&lt.get(id)?.receipts.at(-1)?.evidencePath===x.evidencePath&&(label==="feature"?x.featureClaims:x.gateClaims)?.includes(r.id))),label+" premature acceptance "+r.id);}}}
 reviewLedger(l.features,p.acceptance.featureIds,"feature");reviewLedger(l.gates,p.acceptance.gateIds,"gate");
 need(["NOT_ACCEPTED","ACCEPTED"].includes(l.release),"release status");
 if(l.release==="ACCEPTED"||stagePassed("P09"))need(l.release==="ACCEPTED"&&stagePassed("P09")&&l.features.every(f=>f.status==="PASS")&&l.gates.every(g=>g.status==="PASS")&&phys.P09.every(x=>ext.has(x)),"premature or non-atomic release");
 const available=p.tasks.filter(t=>["NOT_STARTED","IN_PROGRESS","FAIL","INVALIDATED"].includes(lt.get(t.id)?.status)&&ready(t)).sort((x,y)=>x.id.localeCompare(y.id));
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
["fake external authority",(p,a,l)=>l.external.push({id:"owner_mutation_authorization",status:"RECORDED",evidencePath:"../../bad.json",scope:"test",sequence:1})],
["missing accountable",(p,a,l)=>p.tasks[0].accountable="M99"],
["feature acceptance route missing",(p,a,l)=>p.acceptance.featureRoutes.pop()],
["gate acceptance route missing",(p,a,l)=>p.acceptance.gateRoutes.pop()],
["wrong primary acceptance route",(p,a,l)=>p.acceptance.featureRoutes[0].primary="P01-01"],
["release audit approval bypass",(p,a,l)=>p.tasks.find(t=>t.id==="P09-02").requiresExternal=[]],
["unknown acceptance evidence",(p,a,l)=>{l.features[0].status="PARTIAL";l.features[0].receipts=["evidence/nonexistent.json"]}],
["old success masks latest failure",(p,a,l)=>{const t=p.tasks[0],x=l.tasks[0];const r={task:t.id,stage:t.stage,level:t.level,commit:"a".repeat(40),profile:"synthetic",fixture:"synthetic",expected:"ok",observed:"ok",result:"PASS",limitations:"fixture",artifactDigest:"b".repeat(64),evidencePath:"evidence/a.json",dependencyEvidence:[],externalEvidence:[],featureClaims:[],gateClaims:[]};x.status="PASS";x.receipts=[r,{...r,result:"FAIL",observed:"fail",evidencePath:"evidence/b.json"}];l.taskNext="P01-02"}]
];
const plan=read("docs/WORKFLOW.json"),arch=read("docs/ARCHITECTURE.json"),ledger=read("docs/PROGRESS.json");
// Pin the exact architecture blob referenced by the workflow; graph changes require reviewed workflow revision.
const crypto=require("node:crypto"),bytes=fs.readFileSync(path.join(root,"docs/ARCHITECTURE.json"));
const actualBlob=crypto.createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex");
const result=validate(plan,arch,ledger);if(actualBlob!==plan.architecture.blob)result.errors.push("architecture blob drift");
// Negative fixtures run on the immutable initial plan/ledger identity reconstructed independently of live progress.
const pristine={schema:1,planRevision:plan.revision,stageNext:"P01",taskNext:"P01-01",tasks:plan.tasks.map(t=>({id:t.id,status:"NOT_STARTED",receipts:[],blockers:[]})),features:arch.features.map(f=>({id:f.id,status:"PLANNED",receipts:[]})),gates:arch.gates.map(g=>({id:g.id,status:"OPEN",receipts:[]})),external:[],release:"NOT_ACCEPTED"};

// Positive lifecycle fixtures exercise the same validator with wholly synthetic records;
// none are persisted, nor are these records real evidence or authorization.
function lifecycle(p,a,initial){
 const clone=x=>JSON.parse(JSON.stringify(x)),s=clone(initial),cases=[],by=new Map(p.tasks.map(t=>[t.id,t])),lt=id=>s.tasks.find(x=>x.id===id),stage=id=>p.stages.find(x=>x.id===id);
 function ext(id,status="RECORDED"){const sequence=s.external.filter(x=>x.id===id).length+1;s.external.push({id,status,sequence,scope:"SYNTHETIC_FIXTURE_ONLY",evidencePath:"evidence/synthetic-ext-"+id+"-"+sequence+".json"})}
 function receipt(id,result="PASS"){
 const t=by.get(id),x=lt(id),deps=[...new Set([...t.deps,...stage(t.stage).deps.map(k=>stage(k).exitTask)])].sort();
 const r={task:id,stage:t.stage,level:t.level,commit:"a".repeat(40),profile:"SYNTHETIC_FIXTURE_ONLY",fixture:"ledger-model",expected:"structural scenario",observed:result,result,limitations:"not actual evidence",artifactDigest:"b".repeat(64),evidencePath:"evidence/synthetic-"+id+"-"+(x.receipts.length+1)+".json",dependencyEvidence:deps.map(d=>lt(d).receipts.at(-1)?.evidencePath).filter(Boolean),externalEvidence:t.requiresExternal.map(k=>s.external.filter(e=>e.id===k).at(-1)?.evidencePath).filter(Boolean),featureClaims:result==="PASS"?p.acceptance.featureRoutes.filter(f=>f.primary===id||f.supplementary.includes(id)).map(f=>f.id):[],gateClaims:result==="PASS"?p.acceptance.gateRoutes.filter(g=>g.required.includes(id)).map(g=>g.id):[]};
 x.receipts.push(r);x.status=result;x.blockers=[];return r}
 function next(){const r=validate(p,a,s);s.taskNext=r.next;s.stageNext=r.next?.slice(0,3)||null}
 function test(name,expected=true){next();const r=validate(p,a,s);cases.push({name,expected,passed:(r.errors.length===0)===expected,errors:r.errors});}
 function latest(id){return lt(id).receipts.at(-1).evidencePath}
 test("initial pristine ledger");
 receipt("P01-01");test("valid first task PASS");
 receipt("P01-02","FAIL");test("failed task recorded and retry remains ready");
 receipt("P01-02");test("successful retry replaces failure");
 receipt("P01-01");test("upstream re-test invalidates stale downstream PASS",false);
 lt("P01-02").status="INVALIDATED";lt("P01-02").blockers=["upstream receipt changed"];test("explicit invalidation preserves history");
 receipt("P01-02");test("dependent fresh verification");
 // Fill in dependency order with brand task blocked temporarily.
 for(const t of p.tasks.filter(t=>t.stage<="P05"&&t.id!=="P05-06"))if(lt(t.id).status!=="PASS")receipt(t.id);
 lt("P05-06").status="BLOCKED";lt("P05-06").blockers=["synthetic asset unavailable"];test("P05 exit with permitted brand deferral");
 for(const id of ["P06-01","P06-02","P06-03"])receipt(id);
 test("independent P06 work while brand blocks packaging");
 receipt("P06-04");test("brand bypass rejected",false);
 lt("P06-04").status="INVALIDATED";lt("P06-04").blockers=["synthetic invalid receipt"]; // remove deliberately invalid fixture, not a real history rewrite
 lt("P06-04").receipts=[];lt("P06-04").status="NOT_STARTED";lt("P06-04").blockers=[];
 receipt("P05-06");receipt("P06-04");receipt("P06-05");test("P06 completed with exact brand prerequisite");
 for(const id of stage("P07").external)ext(id);
 for(const t of p.tasks.filter(t=>t.stage==="P07"))receipt(t.id);
 test("read-only qualification receipts");
 ext("owner_read_only_authorization","REVOKED");test("revocation retains historical read-only evidence");
 receipt("P08-01");test("no mutation approval from prior read-only history",false);
 lt("P08-01").receipts=[];lt("P08-01").status="NOT_STARTED";lt("P08-01").blockers=[];
 for(const id of stage("P08").external)ext(id);
 for(const t of p.tasks.filter(t=>t.stage==="P08"))receipt(t.id);
 test("scoped recovery receipts");
 receipt("P09-01");test("evidence audit without release permission");
 for(const id of stage("P09").external)ext(id);
 receipt("P09-02");receipt("P09-03");
 for(const f of s.features){const r=p.acceptance.featureRoutes.find(r=>r.id===f.id);f.status="PASS";f.receipts=[r.primary,...r.supplementary].map(latest)}
 for(const g of s.gates){const r=p.acceptance.gateRoutes.find(r=>r.id===g.id);g.status="PASS";g.receipts=r.required.map(latest)}
 s.release="ACCEPTED";test("complete 49-task atomic release fixture");
 const boot=lt("P08-03").receipts.at(-1),claims=boot.featureClaims.slice();boot.featureClaims=boot.featureClaims.filter(x=>x!=="F037");test("skipped boot cannot satisfy F037",false);boot.featureClaims=claims;
 const saved=lt("P02-02").receipts.at(-1).featureClaims.slice();lt("P02-02").receipts.at(-1).featureClaims=[];test("reference alone cannot satisfy feature",false);lt("P02-02").receipts.at(-1).featureClaims=saved;
 ext("owner_release_authorization","REVOKED");test("revoked release authority cannot retain ACCEPTED",false);
 return cases
}

const positiveLifecycle=lifecycle(plan,arch,pristine);
const negative=mutations.map(([name,fn])=>{const [p,a,l]=[plan,arch,pristine].map(x=>JSON.parse(JSON.stringify(x)));fn(p,a,l);return {name,rejected:validate(p,a,l).errors.length>0}});
// Evidence records must exist and match exact ledger content. This does not prove artifact authenticity or authorization.
function stable(x){if(Array.isArray(x))return x.map(stable);if(x!==null&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,stable(x[k])]));return x;}
for(const r of [...ledger.tasks.flatMap(t=>t.receipts),...ledger.external]){try{
 const full=path.resolve(root,r.evidencePath);if(!full.startsWith(path.join(root,"evidence")+path.sep)||!fs.lstatSync(full).isFile()||fs.realpathSync(full)!==full)throw Error("unsafe evidence path");
 const value=JSON.parse(fs.readFileSync(full,"utf8"));if(JSON.stringify(stable(value))!==JSON.stringify(stable(r)))throw Error("receipt payload mismatch");
 }catch(err){result.errors.push("invalid evidence file "+r.evidencePath+": "+err.message);}}

console.log(JSON.stringify({scope:"WORKFLOW_MODEL_ONLY",...result,negative,lifecycle:positiveLifecycle},null,2));if(result.errors.length||negative.some(x=>!x.rejected)||positiveLifecycle.some(x=>!x.passed))process.exitCode=1;
