$ErrorActionPreference='Stop'
$exe=Join-Path $env:RUNNER_TEMP 'thermion-repro-build/THERMION-Offline-Preview.exe'
$out=Join-Path $env:RUNNER_TEMP 'thermion-performance'
if(Test-Path -LiteralPath $out){throw 'Performance directory already exists'}
New-Item -ItemType Directory -Path $out|Out-Null
foreach($trial in 1..3){
 & pwsh -NoProfile -File ./tests/core/portable-smoke.ps1 -Exe $exe -PerformanceReport (Join-Path $out "trial-$trial.json") -Trial $trial
 if($LASTEXITCODE -ne 0){throw "Performance trial failed: $trial"}
}
& ./tests/core/aggregate-performance.ps1 -Directory $out
