# Hosted diagnostic relink only: no product change or owner-local inputs.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
if($env:REPRO_SLOT -cne 'a' -or $env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$'){throw 'Inventory build scope'}
if((git rev-parse HEAD) -cne $env:GITHUB_SHA -or $LASTEXITCODE -ne 0){throw 'Checkout mismatch'}
if(@(git status --porcelain).Count -ne 0 -or $LASTEXITCODE -ne 0){throw 'Checkout not clean'}
foreach($name in @('CL','_CL_','LINK','_LINK_','CXXFLAGS','LDFLAGS','CMAKE_TOOLCHAIN_FILE','VERBOSE')){
    if([Environment]::GetEnvironmentVariable($name)){throw 'Unexpected environment flag'}
}
$b=Join-Path $env:RUNNER_TEMP 'thermion-repro-build'
$record=Join-Path $env:RUNNER_TEMP 'thermion-repro-record/build-a.json'
$r=Get-Content -LiteralPath $record -Raw|ConvertFrom-Json
$exe=Join-Path $b 'THERMION-Offline-Preview.exe'
$before=Hash $exe
if($r.scope -cne 'P06-02_PREPARATION_ONLY' -or $r.commit -cne $env:GITHUB_SHA -or $r.runId -cne $env:GITHUB_RUN_ID -or $r.attempt -ne [int]$env:GITHUB_RUN_ATTEMPT -or $r.slot -cne 'a' -or $r.smoke -cne 'PASS' -or $r.exe.sha256 -cne $before -or $r.exe.bytes -ne (Get-Item -LiteralPath $exe).Length){throw 'Baseline receipt mismatch'}
if($env:VCToolsVersion -cne $r.toolset -or $env:WindowsSDKVersion.TrimEnd('\') -cne $r.sdk -or $env:UCRTVersion -cne $r.ucrt){throw 'Toolchain profile mismatch'}
foreach($tool in $r.tools){
    if((Hash (Get-Command $tool.name -ErrorAction Stop).Source) -cne $tool.sha256){throw 'Tool identity drift'}
}
$work=Join-Path $env:RUNNER_TEMP 'thermion-link-inventory-work'
$out=Join-Path $env:RUNNER_TEMP 'thermion-link-inventory'
if((Test-Path -LiteralPath $work) -or (Test-Path -LiteralPath $out)){throw 'Inventory directory must be fresh'}
New-Item -ItemType Directory -Path $work|Out-Null
$stdout=Join-Path $work 'link.stdout'
$stderr=Join-Path $work 'link.stderr'
try{
    # Preserve the original executable while Ninja performs a new link.
    Move-Item -LiteralPath $exe -Destination (Join-Path $work 'baseline.exe')
    try{
        # CMake's vs_link_exe wrapper buffers successful child output unless
        # its own VERBOSE environment variable is present. The Ninja -v
        # command echo alone does not enable this wrapper output.
        $env:VERBOSE='1'
        # This exact hosted MSVC profile produced searches but no member
        # events with /VERBOSE:LIB. Try full diagnostic verbosity instead.
        $env:_LINK_='/VERBOSE'
        $cmake=(Get-Command cmake.exe).Source
        $process=Start-Process -FilePath $cmake -ArgumentList @('--build',('"'+$b+'"'),'--target','thermion_preview','--verbose','--parallel','2') -RedirectStandardOutput $stdout -RedirectStandardError $stderr -NoNewWindow -Wait -PassThru
        if($process.ExitCode -ne 0){throw 'Diagnostic relink failed'}
    }finally{Remove-Item Env:_LINK_,Env:VERBOSE -ErrorAction SilentlyContinue}
    if((Hash $exe) -cne $before -or (Get-Item -LiteralPath $exe).Length -ne $r.exe.bytes){throw 'Diagnostic relink changed executable'}
    if((Get-Item -LiteralPath $stderr).Length -ne 0){throw 'Unexpected diagnostic stderr'}
    $inventory=& node.exe tests/core/link-inventory.cjs $stdout
    if($LASTEXITCODE -ne 0){throw 'Link inventory parser failed'}
    $selected=$inventory|ConvertFrom-Json
    if($selected.schema -ne 1 -or $selected.loadedEvents -lt 1 -or $selected.uniquePairs -lt 1){throw 'Inventory evidence missing'}
    $receipt=[ordered]@{schema=1;scope='R02_HOST_PREPARATION_ONLY';commit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;attempt=[int]$env:GITHUB_RUN_ATTEMPT;slot='a';toolset=$r.toolset;sdk=$r.sdk;ucrt=$r.ucrt;baseline=$r.exe;relink=$r.exe;byteIdentityVerified=$true;selection=$selected;finalRetainedBytesVerified=$false;rightsVerified=$false;formalAdmission=$false}
    $json=$receipt|ConvertTo-Json -Depth 8
    if([Text.Encoding]::UTF8.GetByteCount($json) -gt 524288){throw 'Inventory receipt cap'}
    New-Item -ItemType Directory -Path $out|Out-Null
    $json|Set-Content -LiteralPath (Join-Path $out 'link-inventory.json') -Encoding utf8
    Write-Output "R02_LINK_INVENTORY_PASS archives=$($selected.archives.Count) pairs=$($selected.uniquePairs) events=$($selected.loadedEvents) denials=$($selected.selfTestDenials) same_exe=1 rights=0"
}finally{
    $saved=Join-Path $work 'baseline.exe'
    if(Test-Path -LiteralPath $saved){
        if(Test-Path -LiteralPath $exe){Remove-Item -LiteralPath $exe -Force}
        Move-Item -LiteralPath $saved -Destination $exe
    }
    Remove-Item -LiteralPath $work -Recurse -Force
}
