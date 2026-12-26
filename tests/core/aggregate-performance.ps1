param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$files=@(Get-ChildItem -LiteralPath $Directory -File -Filter 'trial-*.json'|Sort-Object Name)
if($files.Count -ne 3 -or ($files.Name -join ',') -cne 'trial-1.json,trial-2.json,trial-3.json'){throw 'Three ordered trials required'}
if(Test-Path -LiteralPath (Join-Path $Directory 'summary.json')){throw 'Existing summary; use a fresh measurement directory'}
if($env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}
$r=@($files|ForEach-Object {Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json})
$sha=$r[0].exeSha256
$bytes=$r[0].exeBytes
# Reject coerced strings, Booleans, missing and nonfinite numbers.
function Assert-Number($Value,[double]$Minimum,[bool]$Integer=$false){
 if($Value -isnot [int] -and $Value -isnot [long] -and ($Integer -or $Value -isnot [double])){throw 'Invalid numeric type'}
 if(-not [double]::IsFinite([double]$Value) -or $Value -lt $Minimum){throw 'Invalid numeric range'}
}
function Assert-Measurement($t){
 Assert-Number $t.exeBytes 1 $true
 Assert-Number $t.startupMs 0
 Assert-Number $t.peakPrivateCommitBytes 1 $true
 Assert-Number $t.peakWorkingSetBytes 1 $true
 if($t.runner -cne 'windows-2022' -or $t.image -isnot [string] -or [string]::IsNullOrWhiteSpace($t.image)){throw 'Invalid runner profile'}
 if($t.physicalAccess -isnot [bool] -or $t.embeddedFactoryData -isnot [bool]){throw 'Invalid isolation flag type'}
 if(($t.idle.phase -join ',') -cne 'startup_idle,post_review_idle'){throw 'Invalid window order'}
 foreach($i in $t.idle){
   Assert-Number $i.elapsedMs 20000
   Assert-Number $i.cpuMs 0
   Assert-Number $i.cpuOneCorePercent 0
   Assert-Number $i.privateMaxBytes 1 $true
   if($i.samples.Count -ne 21){throw 'Invalid sample count'}
   $max=0
   foreach($sample in $i.samples){
     foreach($key in @('privateBytes','peakPrivateCommitBytes','workingSetBytes','peakWorkingSetBytes','threads','handles')){
       Assert-Number $sample.$key 1 $true
     }
     if($sample.privateBytes -gt $sample.peakPrivateCommitBytes -or $sample.peakPrivateCommitBytes -gt $t.peakPrivateCommitBytes -or $sample.workingSetBytes -gt $sample.peakWorkingSetBytes -or $sample.peakWorkingSetBytes -gt $t.peakWorkingSetBytes){throw 'Invalid peak counter'}
     $max=[math]::Max([long]$max,[long]$sample.privateBytes)
   }
   $pct=100*$i.cpuMs/$i.elapsedMs
   if($max -ne $i.privateMaxBytes -or [math]::Abs($pct-$i.cpuOneCorePercent) -gt 0.0001){throw 'Invalid aggregate'}
   # Near the threshold a rounded report cannot safely prove a PASS.
   if($i.privateBudgetMet -isnot [bool] -or $i.cpuBudgetMet -isnot [bool] -or $i.privateBudgetMet -ne ($max -lt 20000000) -or $i.cpuBudgetMet -ne ($pct -lt 1) -or ($i.cpuBudgetMet -and [math]::Abs($pct-1) -le 0.0001)){throw 'Invalid budget flags'}
 }
 foreach($review in $t.reviews){
   Assert-Number $review.dialogAndReviewMs 0
   Assert-Number $review.submitToResultMs 0
   if($review.submitToResultMs -gt $review.dialogAndReviewMs){throw 'Invalid review timing'}
 }
}
# Mutate a deep copy of an actual validated record, never its original
# bytes. Denial is required for each independent corrupted observation.
function Test-MeasurementDenials($valid){
 $cases=@(
   {param($v) $v.exeBytes=0},
   {param($v) $v.exeBytes='365056'},
   {param($v) $v.runner='windows-11'},
   {param($v) $v.physicalAccess=0},
   {param($v) $v.idle[1].phase='startup_idle'},
   {param($v) $v.idle[0].samples[0].threads=0},
   {param($v) $v.idle[0].samples[0].peakPrivateCommitBytes=1},
   {param($v) $v.idle[0].samples[0].peakWorkingSetBytes=$v.peakWorkingSetBytes+1},
   {param($v) $v.idle[0].privateBudgetMet=-not $v.idle[0].privateBudgetMet},
   {param($v) $v.idle[0].cpuBudgetMet=-not $v.idle[0].cpuBudgetMet},
   {param($v) $v.idle[0].cpuOneCorePercent=[double]::NaN},
   {param($v) $v.reviews[0].submitToResultMs=$v.reviews[0].dialogAndReviewMs+1},
   {param($v) $v.startupMs=-1}
 )
 $denied=0
 foreach($mutate in $cases){
   $v=$valid|ConvertTo-Json -Depth 8|ConvertFrom-Json
   & $mutate $v
   try{Assert-Measurement $v}catch{++$denied;continue}
   throw 'Measurement negative fixture survived'
 }
 Write-Output "P06_03_MEASUREMENT_VALIDATOR_PASS negative=$denied"
}
$private=@();$cpu=@();$peak=@();$startup=@();$review=@();$index=0
foreach($t in $r){
 ++$index
 if($t.schema -ne 1 -or $t.scope -cne 'P06-03_PREPARATION_ONLY' -or $t.commit -cne $env:GITHUB_SHA -or $t.trial -ne $index -or $t.exeSha256 -cne $sha -or $sha -notmatch '^[a-f0-9]{64}$' -or $t.exeBytes -ne $bytes -or $t.exitCode -ne 0 -or $t.sidecars -ne 0 -or $t.actualClientRuns -ne 0 -or $t.physicalAccess -or $t.embeddedFactoryData -or $t.largeSyntheticBytes -ne 8388608 -or $t.largeOutcome -cne 'capture_rejected' -or $t.idle.Count -ne 2 -or $t.reviews.Count -ne 4){throw 'Trial identity'}
 Assert-Measurement $t
 if($index -eq 1){Test-MeasurementDenials $t}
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
){throw 'Invalid measurement commit'}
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
