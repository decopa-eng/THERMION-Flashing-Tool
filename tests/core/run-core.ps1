$ErrorActionPreference = 'Stop'
function Checked([string]$Exe, [string[]]$Arguments) {
  & $Exe @Arguments
  if ($LASTEXITCODE -ne 0) { throw "$Exe failed: $LASTEXITCODE" }
}
$p=Get-Content -Raw docs/research/TOOLCHAIN-PROFILE.json | ConvertFrom-Json
if ($env:VCToolsVersion -ne $p.toolset -or $env:WindowsSDKVersion.TrimEnd('\') -ne $p.sdk -or $env:UCRTVersion -ne $p.ucrt) { throw 'Unqualified toolchain profile drift' }
foreach($t in $p.toolIdentities) {
  $file=(Get-Command $t.name -ErrorAction Stop).Source
  $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
  Write-Output "CORE_TOOL $($t.name) $hash"
  if($hash -ne $t.sha256) { throw "Unqualified tool identity drift: $($t.name)" }
}
Write-Output "CORE_WINDOWS_PROFILE VCTools=$env:VCToolsVersion SDK=$env:WindowsSDKVersion UCRT=$env:UCRTVersion Image=$env:ImageVersion"
$b=Join-Path $env:RUNNER_TEMP 'thermion-core-build'
New-Item -ItemType Directory -Force (Join-Path $b '.cmake/api/v1/query') | Out-Null
New-Item -ItemType File -Force (Join-Path $b '.cmake/api/v1/query/codemodel-v2') | Out-Null
Checked cmake.exe @('-S','.','-B',$b,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release','-DCMAKE_CXX_COMPILER=cl.exe','-DCMAKE_EXPORT_COMPILE_COMMANDS=ON')
Checked node.exe @('tools/check_foundation.cjs',$b,'ON')
Checked cmake.exe @('--build',$b,'--verbose')
Checked ctest.exe @('--test-dir',$b,'-V','--output-on-failure')
$exe=Join-Path $b 'core_tests.exe'
Write-Output "CORE_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant())"
$inspector=Join-Path $b 'inspector_tests.exe'
Write-Output "INSPECTOR_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $inspector -Algorithm SHA256).Hash.ToLowerInvariant())"
$planner=Join-Path $b 'planner_tests.exe'
Write-Output "PLANNER_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $planner -Algorithm SHA256).Hash.ToLowerInvariant())"
$sim=Join-Path $b 'simulation_tests.exe'
Write-Output "SIMULATION_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $sim -Algorithm SHA256).Hash.ToLowerInvariant())"
$policy=Join-Path $b 'policy_tests.exe'
Write-Output "POLICY_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $policy -Algorithm SHA256).Hash.ToLowerInvariant())"
$foundation=Join-Path $b 'foundation_tests.exe'
Write-Output "FOUNDATION_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $foundation -Algorithm SHA256).Hash.ToLowerInvariant())"
$discovery=Join-Path $b 'discovery_tests.exe'
Write-Output "DISCOVERY_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $discovery -Algorithm SHA256).Hash.ToLowerInvariant())"
$transport=Join-Path $b 'transport_tests.exe'
Write-Output "TRANSPORT_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $transport -Algorithm SHA256).Hash.ToLowerInvariant())"
$session=Join-Path $b 'session_tests.exe'
Write-Output "SESSION_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $session -Algorithm SHA256).Hash.ToLowerInvariant())"
$diag=Join-Path $b 'diagnostics_tests.exe'
Write-Output "DIAGNOSTICS_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $diag -Algorithm SHA256).Hash.ToLowerInvariant())"
$rom=Join-Path $b 'rom_tests.exe'
Write-Output "ROM_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $rom -Algorithm SHA256).Hash.ToLowerInvariant())"
$opt=Join-Path $b 'optimization_tests.exe'
Write-Output "OPTIMIZATION_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $opt -Algorithm SHA256).Hash.ToLowerInvariant())"
Checked python.exe @('tests/flash_protocol/verify_compression.py',$opt)
$pkg=Join-Path $b 'package_tests.exe'
Write-Output "PACKAGE_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $pkg -Algorithm SHA256).Hash.ToLowerInvariant())"
Checked python.exe @('tests/package_intake/verify_sha.py',$pkg)
$bak=Join-Path $b 'backup_tests.exe'
Write-Output "BACKUP_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $bak -Algorithm SHA256).Hash.ToLowerInvariant())"
$journal=Join-Path $b 'journal_tests.exe'
Write-Output "JOURNAL_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash.ToLowerInvariant())"
$verify=Join-Path $b 'verification_tests.exe'
Write-Output "VERIFICATION_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $verify -Algorithm SHA256).Hash.ToLowerInvariant())"
$executor=Join-Path $b 'executor_tests.exe'
Write-Output "EXECUTOR_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $executor -Algorithm SHA256).Hash.ToLowerInvariant())"
$workflow=Join-Path $b 'workflow_tests.exe'
Write-Output "RECOVERY_WORKFLOW_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $workflow -Algorithm SHA256).Hash.ToLowerInvariant())"
$readonlyTests=Join-Path $b 'read_only_tests.exe'
Write-Output "READ_ONLY_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $readonlyTests -Algorithm SHA256).Hash.ToLowerInvariant())"
$reporting=Join-Path $b 'reporting_tests.exe'
Write-Output "REPORTING_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $reporting -Algorithm SHA256).Hash.ToLowerInvariant())"
$presentation=Join-Path $b 'presentation_tests.exe'
Write-Output "PRESENTATION_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $presentation -Algorithm SHA256).Hash.ToLowerInvariant())"
$nativeUi=Join-Path $b 'win32_ui_tests.exe'
Write-Output "NATIVE_UI_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $nativeUi -Algorithm SHA256).Hash.ToLowerInvariant())"
$compositionTests=Join-Path $b 'composition_worker_tests.exe'
Write-Output "COMPOSITION_WORKER_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $compositionTests -Algorithm SHA256).Hash.ToLowerInvariant())"
$intakeTests=Join-Path $b 'intake_tests.exe'
Write-Output "INTAKE_TEST_ARTIFACT sha256=$((Get-FileHash -LiteralPath $intakeTests -Algorithm SHA256).Hash.ToLowerInvariant())"
$cmd=Get-Content -Raw (Join-Path $b 'compile_commands.json')
if($cmd -notmatch '(?i)[/-]MT\b' -or $cmd -match '(?i)[/-]MDd?\b' -or $cmd -notmatch 'std:c\+\+23preview') { throw 'Language or CRT flag mismatch' }
$noTests=Join-Path $env:RUNNER_TEMP 'thermion-no-tests'
New-Item -ItemType Directory -Force (Join-Path $noTests '.cmake/api/v1/query') | Out-Null
New-Item -ItemType File -Force (Join-Path $noTests '.cmake/api/v1/query/codemodel-v2') | Out-Null
Checked cmake.exe @('-S','.','-B',$noTests,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release','-DCMAKE_CXX_COMPILER=cl.exe','-DBUILD_TESTING=OFF')
Checked node.exe @('tools/check_foundation.cjs',$noTests,'OFF')
Checked cmake.exe @('--build',$noTests)
$excluded=@(Get-ChildItem -LiteralPath $noTests -Recurse -File | Where-Object { $_.Name -match 'thermion_simulation|simulation_tests|policy_tests|foundation_tests|discovery_tests|transport_tests|session_tests|diagnostics_tests|rom_tests|optimization_tests|package_tests|backup_tests|journal_tests|verification_tests|executor_tests|workflow_tests|read_only_tests|reporting_tests|presentation_tests|win32_ui_tests|intake_tests|composition_worker_tests' })
if($excluded.Count -ne 0) { throw 'T01 leaked into test-disabled build' }
Write-Output 'SIMULATION_EXCLUSION_PASS'
Checked python.exe @('tests/core/audit_preview_pe.py',(Join-Path $noTests 'THERMION-Offline-Preview.exe'))
Checked python.exe @('tests/core/audit_brand_pe.py',(Join-Path $noTests 'THERMION-Offline-Preview.exe'))
& (Join-Path $PSScriptRoot 'portable-smoke.ps1') -Exe (Join-Path $noTests 'THERMION-Offline-Preview.exe')
if (-not $?) { throw 'Portable smoke failed' }

# CI-only offline preview: approved public brand derivative only, no private factory/device data.
$artifact=Join-Path $env:RUNNER_TEMP 'thermion-preview-ci-artifact'
if(Test-Path -LiteralPath $artifact){throw 'Preview artifact directory already exists'}
New-Item -ItemType Directory -Path $artifact|Out-Null
$preview=Join-Path $noTests 'THERMION-Offline-Preview.exe'
Copy-Item -LiteralPath $preview -Destination (Join-Path $artifact 'THERMION-Offline-Preview.exe')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'portable-smoke.ps1') -Destination (Join-Path $artifact 'portable-smoke.ps1')
$receipt=[ordered]@{scope='CI_OFFLINE_DEVELOPMENT_PREVIEW_NOT_RELEASE';commit=$env:GITHUB_SHA;runner='windows-2022';sha256=(Get-FileHash -LiteralPath $preview -Algorithm SHA256).Hash.ToLowerInvariant();bytes=(Get-Item -LiteralPath $preview).Length;physicalAccess=$false;embeddedFactoryData=$false;cleanWindows11Verified=$false}
$receipt|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $artifact 'preview-identity.json') -Encoding utf8
if(@(Get-ChildItem -LiteralPath $artifact -Force).Count -ne 3){throw 'Unexpected preview artifact contents'}
