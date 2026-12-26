$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP 'thermion-synthetic-packaging'
$build=Join-Path $env:RUNNER_TEMP 'thermion-synthetic-build'
if((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $build)){throw 'Fresh synthetic directories required'}
New-Item -ItemType Directory -Path $root|Out-Null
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
    & pwsh -NoProfile -File ./tests/core/portable-smoke.ps1 -Exe $dest
    if($LASTEXITCODE -ne 0){throw 'Synthetic preview smoke'}
    Remove-Item -LiteralPath $build -Recurse -Force
}
& python tools/local-packaging/test_synthetic_package.py (Join-Path $env:RUNNER_TEMP 'thermion-repro-build/THERMION-Offline-Preview.exe') (Join-Path $root 'a.exe') (Join-Path $root 'b.exe') $root
if($LASTEXITCODE -ne 0){throw 'Synthetic resource verification'}
