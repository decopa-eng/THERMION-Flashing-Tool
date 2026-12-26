'use strict';
// P06-05 preparation: repository hygiene and reviewed workflow blob identities.
// This is not a secret scanner, YAML parser, SBOM or release authorization.
const assert=require('node:assert/strict');
const cp=require('node:child_process');
const {createHash}=require('node:crypto');
// The owner explicitly approved public repository storage of this one exact image.
const brandPath='assets/branding/thermion-logo.webp';
const brandSha='b11f2cb6be917f92aa817d6b4824456a2d546865';
const brandSha256='76ffc6afae9880bd468cf0b9dd6aaf558922706f1e5f5e3055ca7286049934b9';
const iconPath='assets/branding/thermion-logo.ico';
const iconSha='30fd131f057b26a618cbd87d7a8ebb18a85f01e6';
const iconSha256='bcc205e838492e632a62ebae1aad354fc6a15738c7fe83fb7fb50cb87cd990eb';
const pixelsPath='assets/branding/thermion-logo-128.bgra';
const pixelsSha='1de4107dd92d78aebecde4a3372040d1a57a1029';
const pixelsSha256='b30012d2a102d78a3066dc406892f7447e58e3588fcbed6dc32b13a8fb71f7dd';
function brandAllowed(path,sha,bytes){
  const expected=path===brandPath?[brandSha,58178,brandSha256]:path===iconPath?[iconSha,19633,iconSha256]:path===pixelsPath?[pixelsSha,65536,pixelsSha256]:null;
  return expected!==null&&sha===expected[0]&&bytes.length===expected[1]&&createHash('sha256').update(bytes).digest('hex')===expected[2];
}
const {TextDecoder}=require('node:util');
const pins=new Set([
  'actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd',
  'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9',
  'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333',
]);
// Exact reviewed workflow identities cover alternate YAML syntax.
// Review semantic changes before updating a pin. Not a trust boundary
// against a contributor able to modify the checker itself.
const reviewedWorkflows=new Map([
  [
    ".github/workflows/client-qualification.yml",
    "29347488a8dd9a976250af69bd631f4d6d4dcdba"
  ],
  [
    ".github/workflows/design-consistency.yml",
    "2b950561a28d7f1d6558abd3a3c1e70b73b4c407"
  ],
  [
    ".github/workflows/host-foundation.yml",
    "23d7bd26fd0e7e8d0234b2d8b230b745d69b38d1"
  ],
  [
    ".github/workflows/local-runner-check.yml",
    "c2a109a3d99db42dae61cb443e41df02de7a68e6"
  ],
  [
    ".github/workflows/preview-performance.yml",
    "f1753ce917863b1123b0c051d097af7f1b7b2e7d"
  ],
  [
    ".github/workflows/reproducible-preview.yml",
    "eb9baecc156a94f75544505137c3955bc93d2711"
  ],
  [
    ".github/workflows/stub-reference.yml",
    "f433c07f488fe2a9cf46eebca6b208933adc90fa"
  ],
  [
    ".github/workflows/synthetic-packaging.yml",
    "f0c678738ee0ca437bb5261541a3bc3596a12bf3"
  ],
  [
    ".github/workflows/toolchain-probe.yml",
    "8c931526975f8b905ad278d582d3c355fa337dcb"
  ]
]);
const suffixes=new Set(['.cpp','.hpp','.cjs','.py','.ps1','.cmd','.txt','.md','.json','.manifest','.yml']);
function pathAllowed(path,mode,stage='0'){
  if(!['100644','100755'].includes(mode)||stage!=='0')return false;
  if(!/^[A-Za-z0-9._/-]+$/.test(path))return false;
  const parts=path.split('/');
  if(parts.some(p=>!p||p==='.'||p==='..'||/^(private|local|backups|dist|out|vendor|dumps|secrets|\.git)$/i.test(p)))return false;
  if(parts.some(p=>/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p)))return false;
  if(path===brandPath||path===iconPath||path===pixelsPath)return mode==='100644';
  if(parts.length===1)return ['.gitignore','AGENTS.md','PROJECT-STATE.md','README.md','CMakeLists.txt'].includes(path);
  if(!['.github','docs','evidence','research-fixtures','src','tests','tools'].includes(parts[0]))return false;
  if(parts[0]==='.github')return /^\.github\/workflows\/[A-Za-z0-9_-]+\.yml$/.test(path);
  const ext=parts.at(-1).match(/\.[A-Za-z0-9]+$/)?.[0];
  return suffixes.has(ext);
}
function textAllowed(bytes){
  if(bytes.length>512*1024)return false;
  try{
    const s=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    return !/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(s)&&
      !/^version https:\/\/git-lfs\.github\.com\/spec\/v1(?:\r?\n|$)/.test(s);
  }catch{return false;}
}
function actionsAllowed(s){
  // Restrict conventional block-style uses entries; this is a lexical screen.
  for(const line of s.split(/\r?\n/)){
    const m=line.match(/^\s*(?:-\s*)?uses\s*:\s*(.*?)\s*$/);
    if(!m)continue;
    const val=m[1].replace(/\s+#.*$/,'').trim();
    if(!pins.has(val))return false;
  }
  return true;
}
function workflowAllowed(path,sha,bytes,reviewed=reviewedWorkflows){
  return reviewed.get(path)===sha&&actionsAllowed(bytes.toString('utf8'));
}
function workflowSetAllowed(seen,reviewed=reviewedWorkflows){
  return seen.size===reviewed.size&&[...reviewed.keys()].every(p=>seen.has(p));
}
function selfTest(){
  let n=0;
  const yes=(x)=>{assert.equal(x,true);n++};
  const no=(x)=>{assert.equal(x,false);n++};
  yes(pathAllowed(brandPath,'100644'));
  yes(pathAllowed(iconPath,'100644'));
  yes(pathAllowed(pixelsPath,'100644'));
  no(pathAllowed(pixelsPath,'100755'));
  no(pathAllowed('assets/branding/other.bgra','100644'));
  no(brandAllowed(pixelsPath,pixelsSha,Buffer.alloc(65536)));
  no(brandAllowed(pixelsPath,iconSha,Buffer.alloc(65536)));
  no(pathAllowed(iconPath,'100755'));
  no(pathAllowed('assets/branding/other.ico','100644'));
  no(brandAllowed(iconPath,iconSha,Buffer.alloc(19633)));
  no(brandAllowed(iconPath,brandSha,Buffer.alloc(19633)));
  no(pathAllowed(brandPath,'100755'));
  no(pathAllowed('assets/branding/other.webp','100644'));
  no(pathAllowed('assets/branding/thermion-logo.webp','120000'));
  no(brandAllowed(brandPath,brandSha,Buffer.alloc(58178)));
  no(brandAllowed(brandPath,brandSha,Buffer.alloc(58177)));
  yes(pathAllowed('src/core/example.cpp','100644'));
  yes(pathAllowed('tools/test.py','100755'));
  yes(pathAllowed('.github/workflows/ci.yml','100644'));
  for(const p of ['src/x.bin','src/x.BIN','docs/private/a.md','src/dumps/a.txt','docs/a.img','src/a.res','tools/a.payload','src/a.zip','src/a.dll','src/a.png','docs/a\nb.txt','src/../x.cpp','other/a.cpp','src//x.cpp','.github/workflows/ci.yaml','src/a','src/.git/a.cpp'])no(pathAllowed(p,'100644'));
  no(pathAllowed('src/x.cpp','120000'));no(pathAllowed('src/x.cpp','160000'));no(pathAllowed('src/x.cpp','100644','2'));
  yes(textAllowed(Buffer.from('Türkçe\n\ttext\r\n')));
  no(textAllowed(Buffer.from([0,1,2])));no(textAllowed(Buffer.from([0xff])));
  no(textAllowed(Buffer.alloc(512*1024+1,65)));
  no(textAllowed(Buffer.from('version https://git-lfs.github.com/spec/v1\n')));
  yes(actionsAllowed('  - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # pin'));
  no(actionsAllowed('  - uses: actions/checkout@v6'));
  no(actionsAllowed('  uses: unknown/repo@de0fac2e4500dabe0009e67214ff5f5447ce83dd'));
  no(actionsAllowed('  - uses: ./local'));
  for(const p of ['src/CON.cpp','src/aux/a.cpp','src/LPT9.md','src/a./x.cpp','src/NUL.txt'])no(pathAllowed(p,'100644'));
  const path='.github/workflows/test.yml', sha='a'.repeat(40);
  const fixture=new Map([[path,sha]]);
  const good=Buffer.from('  - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd');
  yes(workflowAllowed(path,sha,good,fixture));
  no(workflowAllowed(path,'b'.repeat(40),good,fixture));
  no(workflowAllowed('.github/workflows/new.yml',sha,good,fixture));
  no(workflowAllowed(path,'b'.repeat(40),Buffer.from('steps: [{uses: unknown/repo@main}]'),fixture));
  no(workflowAllowed(path,'b'.repeat(40),Buffer.from('  - "uses": unknown/repo@main'),fixture));
  no(workflowAllowed(path,sha,Buffer.from('  - uses: unknown/repo@main'),fixture));
  yes(workflowSetAllowed(new Set([path]),fixture));
  no(workflowSetAllowed(new Set(),fixture));
  no(workflowSetAllowed(new Set([path,'.github/workflows/new.yml']),fixture));
  no(workflowSetAllowed(new Set(['.github/workflows/renamed.yml']),fixture));
  return n;
}
const cases=selfTest();
const entries=cp.execFileSync('git',['ls-files','--stage','-z'],{maxBuffer:16*1024*1024}).toString('utf8').split('\0').filter(Boolean);
const seen=new Set();const workflows=new Set();
for(const entry of entries){
  const m=entry.match(/^([0-7]{6}) ([a-f0-9]{40}) ([0-3])\t([\s\S]+)$/);
  if(!m||!pathAllowed(m[4],m[1],m[3]))throw new Error('Disallowed tracked path or mode (path omitted)');
  const path=m[4], folded=path.toLowerCase();
  if(seen.has(folded))throw new Error('Case-colliding tracked paths');
  seen.add(folded);
  // Read indexed blobs rather than following a worktree path or symlink.
  const bytes=cp.execFileSync('git',['cat-file','blob',m[2]],{maxBuffer:1024*1024});
  if(path===brandPath||path===iconPath||path===pixelsPath){
    if(!brandAllowed(path,m[2],bytes))throw new Error('Unapproved brand asset identity');
  }else if(!textAllowed(bytes))throw new Error('Disallowed tracked blob at '+path);
  if(path.startsWith('.github/workflows/')){
    workflows.add(path);
    if(!workflowAllowed(path,m[2],bytes))throw new Error('Unreviewed workflow blob or action identity at '+path);
  }
}
if(!seen.has(brandPath)||!seen.has(iconPath)||!seen.has(pixelsPath))throw new Error('Missing approved original or derived brand asset');
if(!entries.length||!workflowSetAllowed(workflows))throw new Error('Missing, renamed or unreviewed workflow inventory');
console.log('P06-05 hygiene screen: '+entries.length+' indexed blobs, '+workflows.size+' workflows, '+cases+' self-test assertions; PASS (reviewed workflow identities; bounded content screen)');
