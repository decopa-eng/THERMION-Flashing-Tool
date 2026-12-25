$ErrorActionPreference = 'Stop'
function Invoke-Checked {
    param([string]$Exe, [string[]]$ArgsList)
    & $Exe @ArgsList
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed: $LASTEXITCODE" }
}
$root = Split-Path -Parent $PSCommandPath
$build = Join-Path $env:RUNNER_TEMP 'thermion-p01-02-probe'
if (Test-Path $build) { throw 'Probe build directory unexpectedly exists' }
$cl = (Get-Command cl.exe -ErrorAction Stop).Source
$link = (Get-Command link.exe -ErrorAction Stop).Source
$cmake = (Get-Command cmake.exe -ErrorAction Stop).Source
$ninja = (Get-Command ninja.exe -ErrorAction Stop).Source
Write-Output "PROFILE VS=$env:VisualStudioVersion VCTools=$env:VCToolsVersion SDK=$env:WindowsSDKVersion UCRT=$env:UCRTVersion ImageOS=$env:ImageOS ImageVersion=$env:ImageVersion"
foreach ($tool in @($cl,$link,$cmake,$ninja)) {
    $file=Get-Item -LiteralPath $tool
    Write-Output "TOOL $($file.Name) version=$($file.VersionInfo.FileVersion) sha256=$((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash.ToLowerInvariant())"
}
Invoke-Checked cmake.exe @('--version')
Invoke-Checked ninja.exe @('--version')
Invoke-Checked cmake.exe @('-S',$root,'-B',$build,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release','-DCMAKE_CXX_COMPILER=cl.exe','-DCMAKE_EXPORT_COMPILE_COMMANDS=ON')
Invoke-Checked cmake.exe @('--build',$build,'--verbose')
Invoke-Checked ctest.exe @('--test-dir',$build,'--output-on-failure')
$exe=Join-Path $build 'toolchain_probe.exe'
Invoke-Checked $exe @()
$headers = (& dumpbin.exe /headers $exe | Out-String)
if ($LASTEXITCODE -ne 0 -or $headers -notmatch '8664 machine \(x64\)' -or $headers -notmatch 'Dynamic base' -or $headers -notmatch 'NX compatible' -or $headers -notmatch 'High Entropy Virtual Addresses' -or $headers -notmatch 'Guard CF') { throw 'PE machine or mitigation mismatch' }
$imports = (& dumpbin.exe /dependents $exe | Out-String)
if ($LASTEXITCODE -ne 0) { throw 'dumpbin failed' }
Write-Output $imports
$dlls = @([regex]::Matches($imports,'(?im)^\s+([a-z0-9_.-]+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
if ($dlls.Count -eq 0) { throw 'No parsed imports' }
$allowed = @('kernel32.dll','kernelbase.dll','ntdll.dll','bcrypt.dll','d2d1.dll','dwrite.dll','ole32.dll','setupapi.dll','user32.dll','advapi32.dll','combase.dll','gdi32.dll','shell32.dll','rpcrt4.dll')
foreach ($dll in $dlls) { if ($dll -notin $allowed) { throw "Unreviewed direct import: $dll" } }
$commands=Get-Content -Raw (Join-Path $build 'compile_commands.json')
if ($commands -notmatch '/MT\b' -or $commands -match '/MDd?\b' -or $commands -notmatch '/std:c\+\+23preview') { throw 'Static CRT or language flag mismatch' }
$hash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "PROBE_ARTIFACT sha256=$hash bytes=$((Get-Item $exe).Length) imports=$($dlls -join ',')"
Write-Output 'P01_02_PROBE_PASS synthetic Windows host only'
