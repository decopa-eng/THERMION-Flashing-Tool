param([Parameter(Mandatory=$true)][string]$Exe,[switch]$ClientOffline,[string]$ExpectedSha256)
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $Exe).Path
$tempRoot=if($ClientOffline){[IO.Path]::GetTempPath()}else{$env:RUNNER_TEMP}
if(-not $tempRoot -or -not (Test-Path -LiteralPath $tempRoot -PathType Container)){throw 'Temp directory missing'}
function Assert-OfflineClient {
 $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
 $cpus=@(Get-CimInstance Win32_Processor -ErrorAction Stop)
 if($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or $cpus.Count -eq 0 -or @($cpus|Where-Object {$_.Architecture -ne 9}).Count -ne 0){throw 'Windows 11 x64 client required'}
 if(@(Get-NetAdapter -IncludeHidden -ErrorAction Stop|Where-Object {$_.Status -eq 'Up'}).Count -ne 0){throw 'Disconnect network in an isolated test VM first; script never changes network settings'}
 if(@(Get-NetRoute -ErrorAction Stop|Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')}).Count -ne 0){throw 'Default network route remains'}
 return [int]$os.BuildNumber
}
$clientBuild=0
if($ClientOffline){
 if($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}
$bytes=[IO.File]::ReadAllBytes($exe)
if($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes,0) -ne 0x5a4d){throw 'DOS header'}
$off=[BitConverter]::ToInt32($bytes,0x3c)
if($off -lt 64 -or $off -gt ($bytes.Length-96) -or [BitConverter]::ToUInt32($bytes,$off) -ne 0x4550){throw 'PE header'}
$optional=$off+24
$flags=[BitConverter]::ToUInt16($bytes,$optional+70)
if([BitConverter]::ToUInt16($bytes,$off+4) -ne 0x8664 -or [BitConverter]::ToUInt16($bytes,$optional) -ne 0x20b -or [BitConverter]::ToUInt16($bytes,$optional+68) -ne 2 -or ($flags -band 0x4160) -ne 0x4160){throw 'x64 GUI PE mitigations'}
$hash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
if($ClientOffline){
 if($hash -ne $ExpectedSha256.ToLowerInvariant()){throw 'Executable SHA-256 mismatch'}
 Write-Output "CLIENT_PRECHECK build=$clientBuild sha256=$hash x64=1 active_adapters=0 default_routes=0"
}else{
$imports=(& dumpbin.exe /dependents $exe | Out-String)
if($LASTEXITCODE -ne 0){throw 'dumpbin failed'}
$dlls=@([regex]::Matches($imports,'(?im)^\s+([a-z0-9_.-]+\.dll)\s*$')|ForEach-Object{$_.Groups[1].Value.ToLowerInvariant()}|Sort-Object -Unique)
$allowed=@('kernel32.dll','kernelbase.dll','ntdll.dll','d2d1.dll','dwrite.dll','ole32.dll','user32.dll','advapi32.dll','combase.dll','gdi32.dll','shell32.dll','rpcrt4.dll','comdlg32.dll','oleaut32.dll','bcrypt.dll')
if($dlls.Count -eq 0){throw 'No imports'}
foreach($dll in $dlls){if($dll -notin $allowed){throw "Unreviewed direct import: $dll"}}
$symbols=(& dumpbin.exe /imports $exe | Out-String)
if($LASTEXITCODE -ne 0 -or $symbols -match '(?im)\b(SetupDiGetClassDevs[AW]?|SetCommState|EscapeCommFunction|WinHttpOpen|InternetOpen[AW]?|WSAStartup)\b'){throw 'Device/network direct imports'}
$manifest=Join-Path $tempRoot 'thermion-preview-manifest.xml'
& mt.exe -nologo "-inputresource:$exe;#1" "-out:$manifest"
if($LASTEXITCODE -ne 0){throw 'Manifest extraction failed'}
[xml]$xml=Get-Content -LiteralPath $manifest -Raw
$priv=$xml.SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
$dpi=$xml.SelectSingleNode("//*[local-name()='dpiAwareness']")
if($null -eq $priv -or $priv.level -ne 'asInvoker' -or $priv.uiAccess -ne 'false' -or $null -eq $dpi -or $dpi.InnerText -ne 'PerMonitorV2'){throw 'Manifest UAC/DPI'}
Write-Output ("PORTABLE_PE machine=8664 subsystem=GUI dllCharacteristics=0x{0:X4} bytes={1} sha256={2} imports={3}" -f $flags,$bytes.Length,$hash,($dlls -join ','))
}
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class PreviewProbe {
 [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h,int id);
 [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
 public delegate bool Enumerator(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(Enumerator f,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent,Enumerator f,IntPtr l);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr h,uint command);
 [DllImport("user32.dll")] static extern IntPtr GetParent(IntPtr h);
 [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder name,int capacity);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll",EntryPoint="PostMessageW")] public static extern bool Post(IntPtr h,uint msg,UIntPtr w,IntPtr l);
 static string ClassName(IntPtr h){var s=new StringBuilder(128);GetClassName(h,s,s.Capacity);return s.ToString();}
 public static IntPtr OwnedDialog(IntPtr owner,uint pid){
   IntPtr found=IntPtr.Zero;
   EnumWindows((h,l)=>{uint p;GetWindowThreadProcessId(h,out p);
     if(p==pid && GetWindow(h,4)==owner && IsWindowVisible(h) && ClassName(h)=="#32770"){found=h;return false;}return true;},IntPtr.Zero);
   return found;
 }
 public static IntPtr FileNameEdit(IntPtr dialog){
   IntPtr found=IntPtr.Zero;int count=0;
   EnumChildWindows(dialog,(h,l)=>{
     if(ClassName(h)!="Edit"||!IsWindowVisible(h)||!IsWindowEnabled(h))return true;
     bool name=GetDlgCtrlID(h)==0x480;
     for(IntPtr p=GetParent(h);!name&&p!=IntPtr.Zero&&p!=dialog;p=GetParent(p))name=GetDlgCtrlID(p)==0x47c;
     if(name){found=h;++count;}return true;
   },IntPtr.Zero);
   return count==1?found:IntPtr.Zero;
 }
 [DllImport("user32.dll",CharSet=CharSet.Unicode,EntryPoint="SendMessageTimeoutW")] public static extern IntPtr Text(IntPtr h,uint msg,UIntPtr w,StringBuilder l,uint flags,uint timeout,out UIntPtr result);
 [DllImport("user32.dll",EntryPoint="SendMessageTimeoutW")] public static extern IntPtr Message(IntPtr h,uint msg,UIntPtr w,IntPtr l,uint flags,uint timeout,out UIntPtr result);
}
'@
$dir=Join-Path $tempRoot ('thermion-portable-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir|Out-Null
$fixture=Join-Path $tempRoot ('thermion-fixture-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture|Out-Null
$good=Join-Path $fixture 'untrusted.bin';[IO.File]::WriteAllBytes($good,[byte[]](0xe9,1,2,3))
$archive=Join-Path $fixture 'archive.bin';[IO.File]::WriteAllBytes($archive,[byte[]](0x50,0x4b,3,4))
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
function Select-Local([IntPtr]$h,[string]$file,[string]$expected){
 $browse=[PreviewProbe]::GetDlgItem($h,107)
 if(-not [PreviewProbe]::IsWindowEnabled($browse) -or -not [PreviewProbe]::Post($h,0x111,[UIntPtr]107,$browse)){throw 'Browse notification failed'}
 $clock=[Diagnostics.Stopwatch]::StartNew();$dialog=[IntPtr]::Zero;$edit=[IntPtr]::Zero
 while($clock.ElapsedMilliseconds -lt 15000){
   $dialog=[PreviewProbe]::OwnedDialog($h,[uint32]$proc.Id)
   if($dialog -ne [IntPtr]::Zero){$edit=[PreviewProbe]::FileNameEdit($dialog);if($edit -ne [IntPtr]::Zero){break}}
   Start-Sleep -Milliseconds 100
 }
 if($dialog -eq [IntPtr]::Zero -or $edit -eq [IntPtr]::Zero){throw 'Native filename control not found'}
 $res=[UIntPtr]::Zero;$name=New-Object Text.StringBuilder 1024
 [void]$name.Append($file)
 if([PreviewProbe]::Text($edit,12,[UIntPtr]::Zero,$name,2,3000,[ref]$res) -eq [IntPtr]::Zero -or $res -eq [UIntPtr]::Zero){throw 'Filename edit failed'}
 $ok=[PreviewProbe]::GetDlgItem($dialog,1)
 if($ok -eq [IntPtr]::Zero -or -not [PreviewProbe]::Post($dialog,0x111,[UIntPtr]1,$ok)){throw 'Dialog OK failed'}
 $clock.Restart();$accepted=$false
 while($clock.ElapsedMilliseconds -lt 15000){
   if($proc.HasExited){throw 'Preview exited during worker'}
   if((Status $h) -like "*$expected*" -and [PreviewProbe]::IsWindowEnabled($browse)){$accepted=$true;break}
   Start-Sleep -Milliseconds 100
 }
 if(-not $accepted){throw 'Worker result not displayed'}
 if([PreviewProbe]::IsWindowEnabled([PreviewProbe]::GetDlgItem($h,103))){throw 'Review authority changed'}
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
 Select-Local $h $good 'Package catalog mismatch'
 $language=[PreviewProbe]::GetDlgItem($h,102);$result=[UIntPtr]::Zero
 if([PreviewProbe]::Message($h,0x111,[UIntPtr]102,$language,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Language notification timeout'}
 if((Status $h) -notlike '*başlangıç testi başarılı*'){throw 'Turkish status missing'}
 Select-Local $h $archive 'Dosya okuma güvenlik kontrolü başarısız'
 if([PreviewProbe]::Message($h,0x10,[UIntPtr]::Zero,[IntPtr]::Zero,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Close notification timeout'}
 if(-not $proc.WaitForExit(10000) -or $proc.ExitCode -ne 0){throw 'Preview did not exit cleanly'}
 $files=@(Get-ChildItem -LiteralPath $dir -Force)
 if($files.Count -ne 1 -or $files[0].Name -ne 'THERMION-Offline-Preview.exe'){throw 'Unexpected sidecar'}
 if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash){throw 'Executable changed'}
 if($ClientOffline){
   if((Assert-OfflineClient) -ne $clientBuild){throw 'Client profile changed'}
   Write-Output "P06_01_CLIENT_SMOKE_PASS build=$clientBuild bytes=$($bytes.Length) sha256=$hash single_file=1 startup_self_test=1 languages=2 worker_reviews=2 exit=0 sidecars=0 native_device_calls=0"
   Write-Output 'Fresh VM baseline, supported build, offline isolation and standard-user status require independent local evidence; adapter and route checks alone do not certify isolation.'
 }else{
   Write-Output "P06_01_PORTABLE_HOST_PASS bytes=$($bytes.Length) sha256=$hash direct_imports=$($dlls.Count) single_file=1 startup_self_test=1 languages=2 worker_reviews=2 catalog_rejected=1 capture_rejected=1 exit=0 sidecars=0 native_device_calls=0"
 }
}finally{
 $env:PATH=$oldPath
 if($null -ne $proc){if(-not $proc.HasExited){$proc.Kill();$proc.WaitForExit()};$proc.Dispose()}
 Remove-Item -LiteralPath $dir -Recurse -Force
 Remove-Item -LiteralPath $fixture -Recurse -Force
}
){throw 'Exact CI executable SHA-256 required'}
 $clientBuild=Assert-OfflineClient
}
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
 public delegate bool Enumerator(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(Enumerator f,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent,Enumerator f,IntPtr l);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr h,uint command);
 [DllImport("user32.dll")] static extern IntPtr GetParent(IntPtr h);
 [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder name,int capacity);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll",EntryPoint="PostMessageW")] public static extern bool Post(IntPtr h,uint msg,UIntPtr w,IntPtr l);
 static string ClassName(IntPtr h){var s=new StringBuilder(128);GetClassName(h,s,s.Capacity);return s.ToString();}
 public static IntPtr OwnedDialog(IntPtr owner,uint pid){
   IntPtr found=IntPtr.Zero;
   EnumWindows((h,l)=>{uint p;GetWindowThreadProcessId(h,out p);
     if(p==pid && GetWindow(h,4)==owner && IsWindowVisible(h) && ClassName(h)=="#32770"){found=h;return false;}return true;},IntPtr.Zero);
   return found;
 }
 public static IntPtr FileNameEdit(IntPtr dialog){
   IntPtr found=IntPtr.Zero;int count=0;
   EnumChildWindows(dialog,(h,l)=>{
     if(ClassName(h)!="Edit"||!IsWindowVisible(h)||!IsWindowEnabled(h))return true;
     bool name=GetDlgCtrlID(h)==0x480;
     for(IntPtr p=GetParent(h);!name&&p!=IntPtr.Zero&&p!=dialog;p=GetParent(p))name=GetDlgCtrlID(p)==0x47c;
     if(name){found=h;++count;}return true;
   },IntPtr.Zero);
   return count==1?found:IntPtr.Zero;
 }
 [DllImport("user32.dll",CharSet=CharSet.Unicode,EntryPoint="SendMessageTimeoutW")] public static extern IntPtr Text(IntPtr h,uint msg,UIntPtr w,StringBuilder l,uint flags,uint timeout,out UIntPtr result);
 [DllImport("user32.dll",EntryPoint="SendMessageTimeoutW")] public static extern IntPtr Message(IntPtr h,uint msg,UIntPtr w,IntPtr l,uint flags,uint timeout,out UIntPtr result);
}
'@
$dir=Join-Path $env:RUNNER_TEMP ('thermion-portable-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir|Out-Null
$fixture=Join-Path $env:RUNNER_TEMP ('thermion-fixture-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture|Out-Null
$good=Join-Path $fixture 'untrusted.bin';[IO.File]::WriteAllBytes($good,[byte[]](0xe9,1,2,3))
$archive=Join-Path $fixture 'archive.bin';[IO.File]::WriteAllBytes($archive,[byte[]](0x50,0x4b,3,4))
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
function Select-Local([IntPtr]$h,[string]$file,[string]$expected){
 $browse=[PreviewProbe]::GetDlgItem($h,107)
 if(-not [PreviewProbe]::IsWindowEnabled($browse) -or -not [PreviewProbe]::Post($h,0x111,[UIntPtr]107,$browse)){throw 'Browse notification failed'}
 $clock=[Diagnostics.Stopwatch]::StartNew();$dialog=[IntPtr]::Zero;$edit=[IntPtr]::Zero
 while($clock.ElapsedMilliseconds -lt 15000){
   $dialog=[PreviewProbe]::OwnedDialog($h,[uint32]$proc.Id)
   if($dialog -ne [IntPtr]::Zero){$edit=[PreviewProbe]::FileNameEdit($dialog);if($edit -ne [IntPtr]::Zero){break}}
   Start-Sleep -Milliseconds 100
 }
 if($dialog -eq [IntPtr]::Zero -or $edit -eq [IntPtr]::Zero){throw 'Native filename control not found'}
 $res=[UIntPtr]::Zero;$name=New-Object Text.StringBuilder 1024
 [void]$name.Append($file)
 if([PreviewProbe]::Text($edit,12,[UIntPtr]::Zero,$name,2,3000,[ref]$res) -eq [IntPtr]::Zero -or $res -eq [UIntPtr]::Zero){throw 'Filename edit failed'}
 $ok=[PreviewProbe]::GetDlgItem($dialog,1)
 if($ok -eq [IntPtr]::Zero -or -not [PreviewProbe]::Post($dialog,0x111,[UIntPtr]1,$ok)){throw 'Dialog OK failed'}
 $clock.Restart();$accepted=$false
 while($clock.ElapsedMilliseconds -lt 15000){
   if($proc.HasExited){throw 'Preview exited during worker'}
   if((Status $h) -like "*$expected*" -and [PreviewProbe]::IsWindowEnabled($browse)){$accepted=$true;break}
   Start-Sleep -Milliseconds 100
 }
 if(-not $accepted){throw 'Worker result not displayed'}
 if([PreviewProbe]::IsWindowEnabled([PreviewProbe]::GetDlgItem($h,103))){throw 'Review authority changed'}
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
 Select-Local $h $good 'Package catalog mismatch'
 $language=[PreviewProbe]::GetDlgItem($h,102);$result=[UIntPtr]::Zero
 if([PreviewProbe]::Message($h,0x111,[UIntPtr]102,$language,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Language notification timeout'}
 if((Status $h) -notlike '*başlangıç testi başarılı*'){throw 'Turkish status missing'}
 Select-Local $h $archive 'Dosya okuma güvenlik kontrolü başarısız'
 if([PreviewProbe]::Message($h,0x10,[UIntPtr]::Zero,[IntPtr]::Zero,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Close notification timeout'}
 if(-not $proc.WaitForExit(10000) -or $proc.ExitCode -ne 0){throw 'Preview did not exit cleanly'}
 $files=@(Get-ChildItem -LiteralPath $dir -Force)
 if($files.Count -ne 1 -or $files[0].Name -ne 'THERMION-Offline-Preview.exe'){throw 'Unexpected sidecar'}
 if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash){throw 'Executable changed'}
 Write-Output "P06_01_PORTABLE_HOST_PASS bytes=$($bytes.Length) sha256=$hash direct_imports=$($dlls.Count) single_file=1 startup_self_test=1 languages=2 worker_reviews=2 catalog_rejected=1 capture_rejected=1 exit=0 sidecars=0 native_device_calls=0"
}finally{
 $env:PATH=$oldPath
 if($null -ne $proc){if(-not $proc.HasExited){$proc.Kill();$proc.WaitForExit()};$proc.Dispose()}
 Remove-Item -LiteralPath $dir -Recurse -Force
 Remove-Item -LiteralPath $fixture -Recurse -Force
}
