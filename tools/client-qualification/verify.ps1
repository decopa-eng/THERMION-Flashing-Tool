param(
    [Parameter(Mandatory=$true)][string]$ArtifactDirectory,
    [Parameter(Mandatory=$true)][string]$ReceiptPath
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'contract.ps1')
# No caller-supplied facts or synthetic mode in the actual verifier.
$before=Get-ClientFacts
$identity=Get-PreviewIdentity
$inputSnapshot=Read-PreviewSnapshot $ArtifactDirectory
$receipt=[IO.Path]::GetFullPath($ReceiptPath)
if(Test-Path -LiteralPath $receipt){throw 'Receipt already exists; will not overwrite'}
$parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($receipt)) -Force
if(-not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Receipt directory is not regular'}
if([IO.Path]::GetExtension($receipt) -ine '.json'){throw 'Receipt must be a JSON file'}
$start=[DateTime]::UtcNow.ToString('o')
$temp=Join-Path ([IO.Path]::GetTempPath()) ('thermion-client-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -ErrorAction Stop|Out-Null
try{
    $exe=Join-Path $temp 'THERMION-Offline-Preview.exe'
    $smoke=Join-Path $temp 'portable-smoke.ps1'
    [IO.File]::WriteAllBytes($exe,$inputSnapshot.Exe)
    [IO.File]::WriteAllBytes($smoke,$inputSnapshot.Script)
    if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $identity.Sha256 -or (Get-FileHash -LiteralPath $smoke -Algorithm SHA256).Hash.ToLowerInvariant() -cne $inputSnapshot.ScriptHash){throw 'Staged identity mismatch'}
    $engine=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # Actual Windows PowerShell 5.1. Honor local execution policy; no bypass.
    $lines=@(& $engine -NoLogo -NoProfile -NonInteractive -File $smoke -Exe $exe -ClientOffline -ExpectedSha256 $identity.Sha256)
    if($LASTEXITCODE -ne 0){throw 'Client smoke process failed'}
    $proof=Read-ClientSmokeProof $lines $before.Build
    $after=Get-ClientFacts
    if(($before|ConvertTo-Json -Compress) -cne ($after|ConvertTo-Json -Compress)){throw 'Client profile changed'}
    if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $identity.Sha256 -or (Get-FileHash -LiteralPath $smoke -Algorithm SHA256).Hash.ToLowerInvariant() -cne $inputSnapshot.ScriptHash){throw 'Staged identity changed'}
    $result=[ordered]@{
        schema=1;task='P06-01';scope='CLIENT_SMOKE_OBSERVATION_NOT_ACCEPTANCE'
        testedCommit=$identity.Commit;hostRun=$identity.Run;artifactId=$identity.Artifact
        exeSha256=$identity.Sha256;exeBytes=$identity.Bytes;smokeSha256=$inputSnapshot.ScriptHash
        startedUtc=$start;endedUtc=[DateTime]::UtcNow.ToString('o')
        clientBefore=$before;clientAfter=$after;observations=$proof
        independentBaselineRequired=$true;supportedEditionBuildReviewRequired=$true
        offlineIsolationReviewRequired=$true;deviceDisconnectedReviewRequired=$true
        driverCompatibilityReviewRequired=$true;finalTaskAccepted=$false
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes(($result|ConvertTo-Json -Depth 6)+[Environment]::NewLine)
    $out=[IO.File]::Open($receipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$out.Write($bytes,0,$bytes.Length);$out.Flush($true)}finally{$out.Dispose()}
    Write-Output 'CLIENT_SMOKE_OBSERVATION_WRITTEN; separate baseline/support/isolation review required'
}finally{
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction Stop
}
