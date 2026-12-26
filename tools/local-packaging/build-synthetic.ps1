$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP 'thermion-synthetic-packaging'
$build=Join-Path $env:RUNNER_TEMP 'thermion-synthetic-build'
if((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $build)){throw 'Fresh synthetic directories required'}
New-Item -ItemType Directory -Path $root|Out-Null
# Negative configurations must fail at the explicit admission guard,
# not merely because of an unrelated compiler/configure failure.
$denials=@(
    ,@('-DTHERMION_REPRO_PREVIEW=ON')
    ,@('-DTHERMION_REPRO_PREVIEW=ON','-DBUILD_TESTING=ON')
    ,@('-DTHERMION_REPRO_PREVIEW=OFF','-DBUILD_TESTING=OFF')
)
$denied=0
foreach($opts in $denials){
    $bad=Join-Path $root "denied-$denied"
    $lines=@(& cmake.exe -S . -B $bad -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=cl.exe -DTHERMION_SYNTHETIC_RESOURCE_TEST=ON @opts 2>&1)
    if($LASTEXITCODE -eq 0 -or ($lines|Out-String) -notmatch 'Synthetic resource test requires Windows MSVC'){throw 'Synthetic option admission guard failed'}
    ++$denied
}
Write-Output "P06_04_CONFIGURATION_DENIALS_PASS count=$denied"
foreach($slot in @('a','b')){
    # Two clean builds in the same canonical path on this host.
    New-Item -ItemType Directory -Path (Join-Path $build '.cmake/api/v1/query') -Force|Out-Null
    New-Item -ItemType File -Path (Join-Path $build '.cmake/api/v1/query/codemodel-v2')|Out-Null
    & cmake.exe -S . -B $build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=cl.exe -DBUILD_TESTING=OFF -DTHERMION_REPRO_PREVIEW=ON -DTHERMION_SYNTHETIC_RESOURCE_TEST=ON
    if($LASTEXITCODE -ne 0){throw 'Synthetic configure'}
    & node.exe tools/check_foundation.cjs $build OFF
    if($LASTEXITCODE -ne 0){throw 'Synthetic graph'}
    & cmake.exe --build $build --target thermion_preview --parallel 2
    if($LASTEXITCODE -ne 0){throw 'Synthetic build'}
    $src=Join-Path $build 'THERMION-Synthetic-Preview.exe'
    $dest=Join-Path $root "$slot.exe"
    Copy-Item -LiteralPath $src -Destination $dest
    # Static bounded import inspection does not map or execute the image.
    # The exact linked identity gate below precedes all resource mapping.
    & python.exe tests/core/audit_preview_pe.py $dest
    if($LASTEXITCODE -ne 0){throw 'Synthetic preview PE import audit'}
    Remove-Item -LiteralPath $build -Recurse -Force
}
& python tools/local-packaging/test_synthetic_package.py (Join-Path $env:RUNNER_TEMP 'thermion-repro-build/THERMION-Offline-Preview.exe') (Join-Path $root 'a.exe') (Join-Path $root 'b.exe') $root
if($LASTEXITCODE -ne 0){throw 'Synthetic resource verification'}

# Both exact known linked identities and resource/format tests must pass
# before launching either packaged preview. Check receipt identity again
# immediately before each launch within the trusted temporary workspace.
$identity=Get-Content -LiteralPath (Join-Path $root 'packaging-result.json') -Raw|ConvertFrom-Json
function Assert-LinkedReceipt([string]$Path){
    if((Get-Item -LiteralPath $Path).Length -ne $identity.exeBytes -or
       (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $identity.exeSha256){
        throw 'Synthetic preview changed after exact identity verification'
    }
}
# The resource-only brand audit uses LoadLibraryExW, unlike the static
# import parser. Complete both brand audits after the exact identity gate
# and before either executable is launched.
foreach($slot in @('a','b')){
    $dest=Join-Path $root "$slot.exe"
    Assert-LinkedReceipt $dest
    & python.exe tests/core/audit_brand_pe.py $dest
    if($LASTEXITCODE -ne 0){throw 'Synthetic preview brand resource audit'}
}
foreach($slot in @('a','b')){
    $dest=Join-Path $root "$slot.exe"
    Assert-LinkedReceipt $dest
    & pwsh -NoProfile -File ./tests/core/portable-smoke.ps1 -Exe $dest
    if($LASTEXITCODE -ne 0){throw 'Synthetic preview smoke'}
}

# Measure the actual synthetic packaged image, not the unembedded baseline.
$measure=Join-Path $root 'performance'
New-Item -ItemType Directory -Path $measure|Out-Null
foreach($trial in 1..3){
    Assert-LinkedReceipt (Join-Path $root 'a.exe')
    & pwsh -NoProfile -File ./tests/core/portable-smoke.ps1 -Exe (Join-Path $root 'a.exe') -PerformanceReport (Join-Path $measure "trial-$trial.json") -Trial $trial
    if($LASTEXITCODE -ne 0){throw 'Packaged resource performance trial'}
}
& ./tests/core/aggregate-performance.ps1 -Directory $measure
$summary=Get-Content -LiteralPath (Join-Path $measure 'summary.json') -Raw|ConvertFrom-Json
$identity=Get-Content -LiteralPath (Join-Path $root 'packaging-result.json') -Raw|ConvertFrom-Json
if($summary.exeSha256 -cne $identity.exeSha256 -or $summary.exeBytes -ne $identity.exeBytes){throw 'Packaged resource measurement identity'}
if(-not $summary.previewSizeBudgetMet -or -not $summary.idlePrivateBudgetMet -or -not $summary.idleCpuBudgetMet){throw 'Packaged synthetic preview budget exceeded'}
Write-Output "P06_04_PACKAGED_BUDGETS_PASS bytes=$($summary.exeBytes) private_max=$($summary.maxIdlePrivateBytes) cpu_max=$($summary.maxIdleCpuOneCorePercent)"
