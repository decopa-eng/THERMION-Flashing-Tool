$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Invoke-Checked([string]$Exe,[string[]]$Arguments){
    & $Exe @Arguments
    if($LASTEXITCODE -ne 0){throw "$Exe failed: $LASTEXITCODE"}
}
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
if($env:REPRO_SLOT -notin @('a','b') -or $env:GITHUB_SHA -notmatch '^[a-f0-9]{40}$' -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]{0,18}$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[1-9][0-9]{0,3}$'){throw 'Build identity'}
if((git rev-parse HEAD) -cne $env:GITHUB_SHA -or $LASTEXITCODE -ne 0){throw 'Checkout mismatch'}
if(@(git status --porcelain).Count -ne 0 -or $LASTEXITCODE -ne 0){throw 'Checkout not clean'}
$p=Get-Content -Raw docs/research/TOOLCHAIN-PROFILE.json | ConvertFrom-Json
if($env:VCToolsVersion -ne $p.toolset -or $env:WindowsSDKVersion.TrimEnd('\') -ne $p.sdk -or $env:UCRTVersion -ne $p.ucrt){throw 'Toolchain profile drift'}
$tools=@()
foreach($name in @('cl.exe','link.exe','cmake.exe','ninja.exe','lib.exe','rc.exe','mt.exe')){
    $file=(Get-Command $name -ErrorAction Stop).Source
    $hash=Hash $file
    $pin=@($p.toolIdentities|Where-Object {$_.name -eq $name})
    if($pin.Count -eq 1 -and $hash -cne $pin[0].sha256){throw "Tool identity drift: $name"}
    $tools+= [ordered]@{name=$name;sha256=$hash;version=(Get-Item -LiteralPath $file).VersionInfo.FileVersion}
    Write-Output "REPRO_TOOL $name $hash"
}
# Prevent inherited compiler/linker option injection.
foreach($name in @('CL','_CL_','LINK','_LINK_','CXXFLAGS','LDFLAGS','CMAKE_TOOLCHAIN_FILE')){
    if([Environment]::GetEnvironmentVariable($name)){throw "Unexpected environment flag: $name"}
}
$paths=@(git ls-files -- CMakeLists.txt src assets/branding/thermion-logo.webp assets/branding/thermion-logo.ico assets/branding/thermion-logo-128.bgra docs/ARCHITECTURE.json tools/check_foundation.cjs)
if($LASTEXITCODE -ne 0 -or $paths.Count -lt 2){throw 'Source inventory missing'}
$inputs=@()
foreach($path in $paths){
    if($path -notmatch '^[A-Za-z0-9_./-]+$'){throw 'Unexpected source path'}
    $inputs+=[ordered]@{path=$path;sha256=(Hash $path)}
    if($path -match '\.(cpp|hpp|h|c)$' -and (Get-Content -Raw -LiteralPath $path) -match '\b__(DATE|TIME|TIMESTAMP|FILE|FILEW)__\b'){throw "Nondeterministic source macro: $path"}
}
$source=(git rev-parse 'HEAD^{tree}').Trim()
if($LASTEXITCODE -ne 0){throw 'Git tree identity'}
$b=Join-Path $env:RUNNER_TEMP 'thermion-repro-build'
# Canonical path layout on separate freshly provisioned hosted machines.
$layout=(Get-Location).Path+'|'+$b
$alg=[Security.Cryptography.SHA256]::Create()
try{$layoutHash=([BitConverter]::ToString($alg.ComputeHash([Text.Encoding]::UTF8.GetBytes($layout)))).Replace('-','').ToLowerInvariant()}finally{$alg.Dispose()}
if(Test-Path -LiteralPath $b){throw 'Build directory is not fresh'}
New-Item -ItemType Directory (Join-Path $b '.cmake/api/v1/query') -Force|Out-Null
New-Item -ItemType File (Join-Path $b '.cmake/api/v1/query/codemodel-v2')|Out-Null
Invoke-Checked cmake.exe @('-S','.','-B',$b,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release','-DCMAKE_CXX_COMPILER=cl.exe','-DBUILD_TESTING=OFF','-DTHERMION_REPRO_PREVIEW=ON','-DCMAKE_EXPORT_COMPILE_COMMANDS=ON')
Invoke-Checked node.exe @('tools/check_foundation.cjs',$b,'OFF')
Invoke-Checked cmake.exe @('--build',$b,'--target','thermion_preview','--verbose','--parallel','2')
$commands=Get-Content -Raw -LiteralPath (Join-Path $b 'compile_commands.json')
if($commands -notmatch '/Brepro' -or $commands -notmatch '(?i)[/-]MT\b' -or $commands -match '(?i)[/-]MDd?\b' -or $commands -notmatch 'std:c\+\+23preview'){throw 'Language/CRT profile mismatch'}
$ninja=Get-Content -Raw -LiteralPath (Join-Path $b 'build.ninja')
if($ninja -notmatch '/Brepro' -or $ninja -notmatch '/INCREMENTAL:NO'){throw 'Repro link flags missing'}
$exe=Join-Path $b 'THERMION-Offline-Preview.exe'
$before=Hash $exe
# Diagnostic hashes only, never rewrite the PE or disclose checkout paths.
$raw=[IO.File]::ReadAllBytes($exe)
$pe=[BitConverter]::ToInt32($raw,0x3c)
if($pe -lt 64 -or $pe -gt $raw.Length-264 -or [BitConverter]::ToUInt32($raw,$pe) -ne 0x4550){throw 'PE diagnostic header'}
$count=[BitConverter]::ToUInt16($raw,$pe+6)
$optional=[BitConverter]::ToUInt16($raw,$pe+20)
$sectionOffset=$pe+24+$optional
if($count -lt 1 -or $count -gt 96 -or $sectionOffset+$count*40 -gt $raw.Length){throw 'PE section table bounds'}
$sections=@()
for($i=0;$i -lt $count;++$i){
  $off=$sectionOffset+$i*40
  $name=[Text.Encoding]::ASCII.GetString($raw,$off,8).TrimEnd([char]0)
  $size=[BitConverter]::ToUInt32($raw,$off+16);$start=[BitConverter]::ToUInt32($raw,$off+20)
  if([uint64]$start+$size -gt $raw.Length){throw 'PE section bounds'}
  $alg=[Security.Cryptography.SHA256]::Create()
  try{$hash=([BitConverter]::ToString($alg.ComputeHash($raw,[int]$start,[int]$size))).Replace('-','').ToLowerInvariant()}finally{$alg.Dispose()}
  $sections+=[ordered]@{name=$name;bytes=$size;sha256=$hash}
  Write-Output "REPRO_SECTION $name bytes=$size sha256=$hash"
}
Write-Output "REPRO_PE timestamp=$([BitConverter]::ToUInt32($raw,$pe+8)) checksum=$([BitConverter]::ToUInt32($raw,$pe+24+64))"
Invoke-Checked python.exe @('tests/core/audit_preview_pe.py',$exe)
Invoke-Checked python.exe @('tests/core/audit_brand_pe.py',$exe)
& ./tests/core/portable-smoke.ps1 -Exe $exe
if(-not $? -or (Hash $exe) -cne $before){throw 'Smoke failed or changed binary'}
$record=[ordered]@{
 schema=1;scope='P06-02_PREPARATION_ONLY';commit=$env:GITHUB_SHA;tree=$source;slot=$env:REPRO_SLOT
 runId=$env:GITHUB_RUN_ID;attempt=[int]$env:GITHUB_RUN_ATTEMPT
 runner='windows-2022';image=$env:ImageVersion;toolset=$env:VCToolsVersion;sdk=$p.sdk;ucrt=$p.ucrt
 configuration='Release; Ninja; BUILD_TESTING=OFF; THERMION_REPRO_PREVIEW=ON'
 layoutSha256=$layoutHash;tools=$tools;inputs=$inputs;exe=[ordered]@{bytes=(Get-Item -LiteralPath $exe).Length;sha256=$before}
 sections=$sections;smoke='PASS';signed=$false;embeddedFactoryData=$false;physicalAccess=$false;cleanClientVerified=$false
}
$out=Join-Path $env:RUNNER_TEMP 'thermion-repro-record'
New-Item -ItemType Directory -Path $out|Out-Null
$record|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $out "build-$($env:REPRO_SLOT).json") -Encoding utf8
Write-Output "P06_02_BUILD_PASS slot=$($env:REPRO_SLOT) bytes=$($record.exe.bytes) sha256=$before inputs=$($inputs.Count)"
