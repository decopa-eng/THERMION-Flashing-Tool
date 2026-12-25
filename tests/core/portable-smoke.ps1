param([Parameter(Mandatory=$true)][string]$Exe)
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $Exe).Path
$bytes=[IO.File]::ReadAllBytes($exe)
if($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes,0) -ne 0x5a4d){throw 'DOS header'}
$off=[BitConverter]::ToInt32($bytes,0x3c)
if($off -lt 64 -or $off -gt ($bytes.Length-96) -or [BitConverter]::ToUInt32($bytes,$off) -ne 0x4550){throw 'PE header'}
$optional=$off+24
$flags=[BitConverter]::ToUInt16($bytes,$optional+70)
if([BitConverter]::ToUInt16($bytes,$off+4) -ne 0x8664 -or [BitConverter]::ToUInt16($bytes,$optional) -ne 0x20b -or [BitConverter]::ToUInt16($bytes,$optional+68) -ne 2 -or ($flags -band 0x4160) -ne 0x4160){throw 'x64 GUI PE mitigations'}
$imports=(& dumpbin.exe /dependents $exe | Out-String)
if($LASTEXITCODE -ne 0){throw 'dumpbin failed'}
$dlls=@([regex]::Matches($imports,'(?im)^\s+([a-z0-9_.-]+\.dll)\s*$')|ForEach-Object{$_.Groups[1].Value.ToLowerInvariant()}|Sort-Object -Unique)
$allowed=@('kernel32.dll','kernelbase.dll','ntdll.dll','d2d1.dll','dwrite.dll','ole32.dll','user32.dll','advapi32.dll','combase.dll','gdi32.dll','shell32.dll','rpcrt4.dll','comdlg32.dll','oleaut32.dll','bcrypt.dll')
if($dlls.Count -eq 0){throw 'No imports'}
foreach($dll in $dlls){if($dll -notin $allowed){throw "Unreviewed direct import: $dll"}}
$symbols=(& dumpbin.exe /imports $exe | Out-String)
if($LASTEXITCODE -ne 0 -or $symbols -match '(?im)\b(SetupDiGetClassDevs[AW]?|SetCommState|EscapeCommFunction|WinHttpOpen|InternetOpen[AW]?|WSAStartup)\b'){throw 'Device/network direct imports'}
$manifest=Join-Path $env:RUNNER_TEMP 'thermion-preview-manifest.xml'
& mt.exe -nologo "-inputresource:$exe;#1" "-out:$manifest"
if($LASTEXITCODE -ne 0){throw 'Manifest extraction failed'}
[xml]$xml=Get-Content -LiteralPath $manifest -Raw
$priv=$xml.SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
$dpi=$xml.SelectSingleNode("//*[local-name()='dpiAwareness']")
if($null -eq $priv -or $priv.level -ne 'asInvoker' -or $priv.uiAccess -ne 'false' -or $null -eq $dpi -or $dpi.InnerText -ne 'PerMonitorV2'){throw 'Manifest UAC/DPI'}
$hash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output ("PORTABLE_PE machine=8664 subsystem=GUI dllCharacteristics=0x{0:X4} bytes={1} sha256={2} imports={3}" -f $flags,$bytes.Length,$hash,($dlls -join ','))
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class PreviewProbe {
 [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h,int id);
 [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
 [DllImport("user32.dll",CharSet=CharSet.Unicode,EntryPoint="SendMessageTimeoutW")] public static extern IntPtr Text(IntPtr h,uint msg,UIntPtr w,StringBuilder l,uint flags,uint timeout,out UIntPtr result);
 [DllImport("user32.dll",EntryPoint="SendMessageTimeoutW")] public static extern IntPtr Message(IntPtr h,uint msg,UIntPtr w,IntPtr l,uint flags,uint timeout,out UIntPtr result);
}
'@
$dir=Join-Path $env:RUNNER_TEMP ('thermion-portable-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir|Out-Null
$copy=Join-Path $dir 'THERMION-Offline-Preview.exe'
Copy-Item -LiteralPath $exe -Destination $copy
$oldPath=$env:PATH;$proc=$null
function Status([IntPtr]$h){
 $child=[PreviewProbe]::GetDlgItem($h,105)
 if($child -eq [IntPtr]::Zero){throw 'Status control missing'}
 $buffer=New-Object Text.StringBuilder 8192
 $result=[UIntPtr]::Zero
 if([PreviewProbe]::Text($child,13,[UIntPtr]8192,$buffer,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Status timeout'}
 return $buffer.ToString()
}
try {
 $env:PATH="$env:SystemRoot\System32;$env:SystemRoot"
 $proc=Start-Process -FilePath $copy -WorkingDirectory $dir -PassThru
 $watch=[Diagnostics.Stopwatch]::StartNew()
 $h=[IntPtr]::Zero
 while($watch.ElapsedMilliseconds -lt 20000){
   $proc.Refresh();if($proc.HasExited){throw "Preview exited early: $($proc.ExitCode)"}
   $h=$proc.MainWindowHandle
   if($h -ne [IntPtr]::Zero -and $proc.MainWindowTitle -like '*Offline Preview*'){break}
   Start-Sleep -Milliseconds 100
 }
 if($h -eq [IntPtr]::Zero -or $proc.MainWindowTitle -notlike '*Offline Preview*'){throw 'Window not ready'}
 $status=Status $h
 if($status -notlike '*OFFLINE PREVIEW*startup self-test passed*no device access*'){throw 'Offline self-test status missing'}
 $browse=[PreviewProbe]::GetDlgItem($h,107)
 $review=[PreviewProbe]::GetDlgItem($h,103)
 if($browse -eq [IntPtr]::Zero -or $review -eq [IntPtr]::Zero -or -not [PreviewProbe]::IsWindowEnabled($browse) -or [PreviewProbe]::IsWindowEnabled($review)){throw 'Offline control authority'}
 $language=[PreviewProbe]::GetDlgItem($h,102);$result=[UIntPtr]::Zero
 if([PreviewProbe]::Message($h,0x111,[UIntPtr]102,$language,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Language notification timeout'}
 if((Status $h) -notlike '*başlangıç testi başarılı*'){throw 'Turkish status missing'}
 if([PreviewProbe]::Message($h,0x10,[UIntPtr]::Zero,[IntPtr]::Zero,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Close notification timeout'}
 if(-not $proc.WaitForExit(10000) -or $proc.ExitCode -ne 0){throw 'Preview did not exit cleanly'}
 $files=@(Get-ChildItem -LiteralPath $dir -Force)
 if($files.Count -ne 1 -or $files[0].Name -ne 'THERMION-Offline-Preview.exe'){throw 'Unexpected sidecar'}
 if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash){throw 'Executable changed'}
 Write-Output "P06_01_PORTABLE_HOST_PASS bytes=$($bytes.Length) sha256=$hash direct_imports=$($dlls.Count) single_file=1 startup_self_test=1 languages=2 exit=0 sidecars=0 native_device_calls=0"
}finally{
 $env:PATH=$oldPath
 if($null -ne $proc){if(-not $proc.HasExited){$proc.Kill();$proc.WaitForExit()};$proc.Dispose()}
 Remove-Item -LiteralPath $dir -Recurse -Force
}
