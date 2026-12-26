'use strict';
// P06-05 preparation: repository hygiene and exact CI action identity screen.
// This is not a secret scanner, YAML parser, SBOM or release authorization.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const cp=require('node:child_process');
const {TextDecoder}=require('node:util');
const pins=new Set([
  'actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd',
  'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9',
  'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333',
]);
const suffixes=new Set(['.cpp','.hpp','.cjs','.py','.ps1','.cmd','.txt','.md','.json','.manifest','.yml']);
function pathAllowed(path,mode,stage='0'){
  if(!['100644','100755'].includes(mode)||stage!=='0')return false;
  if(!/^[A-Za-z0-9._/-]+$/.test(path))return false;
  const parts=path.split('/');
  if(parts.some(p=>!p||p==='.'||p==='..'||/^(private|local|backups|dist|out|vendor|dumps|secrets|\.git)$/i.test(p)))return false;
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
function selfTest(){
  let n=0;
  const yes=(x)=>{assert.equal(x,true);n++};
  const no=(x)=>{assert.equal(x,false);n++};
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
  return n;
}
const cases=selfTest();
const entries=cp.execFileSync('git',['ls-files','--stage','-z'],{maxBuffer:16*1024*1024}).toString('utf8').split('\0').filter(Boolean);
const seen=new Set();let workflows=0;
for(const entry of entries){
  const m=entry.match(/^([0-7]{6}) ([a-f0-9]{40}) ([0-3])\t([\s\S]+)$/);
  if(!m||!pathAllowed(m[4],m[1],m[3]))throw new Error('Disallowed tracked path or mode (path omitted)');
  const path=m[4], folded=path.toLowerCase();
  if(seen.has(folded))throw new Error('Case-colliding tracked paths');
  seen.add(folded);
  // Read indexed blobs rather than following a worktree path or symlink.
  const bytes=cp.execFileSync('git',['cat-file','blob',m[2]],{maxBuffer:1024*1024});
  if(!textAllowed(bytes))throw new Error('Disallowed tracked blob at '+path);
  if(path.startsWith('.github/workflows/')){
    workflows++;
    if(!actionsAllowed(bytes.toString('utf8')))throw new Error('Unreviewed action identity at '+path);
  }
}
if(!entries.length||!workflows)throw new Error('Empty audit scope');
console.log('P06-05 hygiene screen: '+entries.length+' indexed blobs, '+workflows+' workflows, '+cases+' self-test assertions; PASS (bounded lexical check only)');
