param([Parameter(Mandatory=$true)][string]$ArtifactDirectory)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'contract.ps1')
function Require($Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Deny([scriptblock]$Action){
    try{& $Action|Out-Null}catch{return}
    throw 'Negative case was accepted'
}
$id=Get-PreviewIdentity
$good=Read-PreviewSnapshot $ArtifactDirectory
Require ($good.Exe.Length -eq $id.Bytes) 'Exact executable length'
Require ((Get-BytesHash $good.Exe) -ceq $id.Sha256) 'Exact executable digest'
Require ($good.ScriptHash -cin $id.SmokeHashes) 'Exact verifier digest'
$root=Join-Path ([IO.Path]::GetTempPath()) ('thermion-contract-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root|Out-Null
try{
    $receipt=Join-Path $root 'must-not-exist.json'
    $realDenied=$false
    try{& (Join-Path $PSScriptRoot 'verify.ps1') -ArtifactDirectory $ArtifactDirectory -ReceiptPath $receipt|Out-Null}catch{
        if($_.Exception.Message -notlike '*Windows 11 x64 client required*'){throw}
        $realDenied=$true
    }
    Require $realDenied 'Actual Server preflight must refuse'
    Require (-not (Test-Path -LiteralPath $receipt)) 'Refusal wrote evidence'
    $facts=[ordered]@{ProductType=1;Build=26100;Ubr=123;Sku=48;Architecture='x64';Process64=$true;Elevated=$false;AdminGroup=$false;UpAdapters=0;DefaultRoutes=0}
    Assert-ClientFacts ([pscustomobject]$facts)
    $denials=0
    foreach($case in @(@('ProductType',3),@('Build',19045),@('Architecture','arm64'),@('Process64',$false),@('Elevated',$true),@('AdminGroup',$true),@('UpAdapters',1),@('DefaultRoutes',1),@('Sku',0),@('Ubr',-1))){
        $copy=[ordered]@{};foreach($k in $facts.Keys){$copy[$k]=$facts[$k]};$copy[$case[0]]=$case[1]
        Deny {Assert-ClientFacts ([pscustomobject]$copy)};++$denials
    }
    $pre="CLIENT_PRECHECK build=26100 sha256=$($id.Sha256) x64=1 active_adapters=0 default_routes=0 elevated=0"
    $pass="P06_01_CLIENT_SMOKE_PASS build=26100 bytes=$($id.Bytes) sha256=$($id.Sha256) single_file=1 startup_self_test=1 languages=2 worker_reviews=2 exit=0 sidecars=0 native_device_calls=0"
    Require ((Read-ClientSmokeProof @($pre,$pass) 26100).workerReviews -eq 2) 'Synthetic valid proof'
    $cases=@(
        ,@($pass)
        ,@($pre)
        ,@($pre,$pass,$pass)
        ,@($pre,$pre,$pass)
        ,@($pass,$pre)
        ,@($pre,$pass.Replace('worker_reviews=2','worker_reviews=1'))
        ,@($pre,$pass.Replace($id.Sha256,('0'*64)))
        ,@($pre,$pass.Replace('build=26100','build=26200'))
        ,@($pre,$pass,'P06_01_PORTABLE_HOST_PASS fake')
        ,@($pre,$pass.Replace('exit=0','exit=1'))
    )
    foreach($case in $cases){
        Deny {Read-ClientSmokeProof $case 26100};++$denials
    }
    foreach($name in @('THERMION-Offline-Preview.exe','portable-smoke.ps1','preview-identity.json')){
        Copy-Item -LiteralPath (Join-Path $ArtifactDirectory $name) -Destination (Join-Path $root $name)
    }
    $exe=Join-Path $root 'THERMION-Offline-Preview.exe'
    $bad=[byte[]]$good.Exe.Clone();$bad[100]=$bad[100] -bxor 1;[IO.File]::WriteAllBytes($exe,$bad)
    Deny {Read-PreviewSnapshot $root};++$denials
    [IO.File]::WriteAllBytes($exe,$good.Exe)
    $script=Join-Path $root 'portable-smoke.ps1'
    [IO.File]::WriteAllText($script,'throw "modified"')
    Deny {Read-PreviewSnapshot $root};++$denials
    [IO.File]::WriteAllBytes($script,$good.Script)
    $meta=Join-Path $root 'preview-identity.json'
    $original=[IO.File]::ReadAllBytes($meta)
    $obj=Get-Content -LiteralPath $meta -Raw|ConvertFrom-Json
    $obj.cleanWindows11Verified=$true
    $obj|ConvertTo-Json|Set-Content -LiteralPath $meta -Encoding UTF8
    Deny {Read-PreviewSnapshot $root};++$denials
    [IO.File]::WriteAllBytes($meta,$original)
    Require ((Read-PreviewSnapshot $root).ScriptHash -ceq $good.ScriptHash) 'Restored snapshot'
    # Actual filesystem path tests, synthetic observation payload only.
    Push-Location -LiteralPath $root
    try{
        $relative=Resolve-ObservationPath '.\relative-observation.json'
        Require ($relative -ceq (Join-Path $root 'relative-observation.json')) 'Relative PowerShell location mismatch'
        $payload=[Text.Encoding]::UTF8.GetBytes('{"synthetic":true}')
        Write-ObservationNew $relative $payload
        Require ((Get-BytesHash ([IO.File]::ReadAllBytes($relative))) -ceq (Get-BytesHash $payload)) 'Observation bytes changed'
        Deny {Resolve-ObservationPath '.\relative-observation.json'};++$denials
        Deny {Write-ObservationNew $relative ([byte[]](1))};++$denials
        Require ((Get-BytesHash ([IO.File]::ReadAllBytes($relative))) -ceq (Get-BytesHash $payload)) 'Existing observation overwritten'
        Deny {Resolve-ObservationPath '.\invalid.txt'};++$denials
        Deny {Resolve-ObservationPath '.\missing\result.json'};++$denials
        Deny {Write-ObservationNew (Join-Path $root 'empty.json') ([byte[]]@())};++$denials
        Require (-not (Test-Path -LiteralPath (Join-Path $root 'empty.json'))) 'Empty observation created'
    }finally{Pop-Location}
    Write-Output "P06_01_CLIENT_CONTRACT_PASS ps=$($PSVersionTable.PSVersion) exact_artifact=1 actual_server_denied=1 synthetic_denials=$denials actual_client_runs=0"
}finally{Remove-Item -LiteralPath $root -Recurse -Force}
