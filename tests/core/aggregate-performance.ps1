param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$files=@(Get-ChildItem -LiteralPath $Directory -File -Filter 'trial-*.json'|Sort-Object Name)
if($files.Count -ne 3){throw 'Three trials required'}
$r=@($files|ForEach-Object {Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json})
$sha=$r[0].exeSha256
$bytes=$r[0].exeBytes
$private=@();$cpu=@();$peak=@();$startup=@();$review=@();$index=0
foreach($t in $r){
 ++$index
 if($t.schema -ne 1 -or $t.scope -cne 'P06-03_PREPARATION_ONLY' -or $t.commit -cne $env:GITHUB_SHA -or $t.trial -ne $index -or $t.exeSha256 -cne $sha -or $sha -notmatch '^[a-f0-9]{64}$' -or $t.exeBytes -ne $bytes -or $t.exitCode -ne 0 -or $t.sidecars -ne 0 -or $t.actualClientRuns -ne 0 -or $t.physicalAccess -or $t.embeddedFactoryData -or $t.largeSyntheticBytes -ne 8388608 -or $t.largeOutcome -cne 'capture_rejected' -or $t.idle.Count -ne 2 -or $t.reviews.Count -ne 4){throw 'Trial identity'}
 foreach($i in $t.idle){
   if($i.samples.Count -ne 21 -or $i.elapsedMs -lt 20000 -or $i.cpuMs -lt 0){throw 'Invalid sample window'}
   $max=($i.samples|ForEach-Object {$_.privateBytes}|Measure-Object -Maximum).Maximum
   $pct=100*$i.cpuMs/$i.elapsedMs
   if($max -ne $i.privateMaxBytes -or [math]::Abs($pct-$i.cpuOneCorePercent) -gt 0.0001 -or $max -le 0){throw 'Invalid aggregate'}
   $private+=$max;$cpu+=$i.cpuOneCorePercent
 }
 $peak+=$t.peakPrivateCommitBytes;$startup+=$t.startupMs;$review+=$t.reviews[3].submitToResultMs
}
$maxPrivate=($private|Measure-Object -Maximum).Maximum
$maxCpu=($cpu|Measure-Object -Maximum).Maximum
$maxPeak=($peak|Measure-Object -Maximum).Maximum
$maxStart=($startup|Measure-Object -Maximum).Maximum
$maxReview=($review|Measure-Object -Maximum).Maximum
$result=[ordered]@{schema=1;scope='P06-03_HOST_OBSERVATION_NOT_ACCEPTANCE';commit=$env:GITHUB_SHA;exeSha256=$sha;exeBytes=$bytes;trials=3;idleWindows=6;samples=126;maxIdlePrivateBytes=[long]$maxPrivate;maxIdleCpuOneCorePercent=$maxCpu;maxObservedLifetimePrivateCommitBytes=[long]$maxPeak;maxStartupMs=$maxStart;maxLargeSubmitToResultMs=$maxReview;previewSizeBudgetMet=($bytes -lt 5000000);idlePrivateBudgetMet=($maxPrivate -lt 20000000);idleCpuBudgetMet=($maxCpu -lt 1);finalEmbeddedSizeVerified=$false;actualClientRuns=0}
$result|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $Directory 'summary.json') -Encoding utf8
Write-Output "P06_03_HOST_MEASUREMENT trials=3 windows=6 samples=126 bytes=$bytes sha256=$sha private_max=$maxPrivate cpu_max=$maxCpu peak_private=$maxPeak startup_max_ms=$maxStart large_review_max_ms=$maxReview size_preview=$($result.previewSizeBudgetMet) private_budget=$($result.idlePrivateBudgetMet) cpu_budget=$($result.idleCpuBudgetMet)"
