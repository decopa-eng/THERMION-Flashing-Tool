param([Parameter(Mandatory=$true)][string]$Exe,[switch]$ClientOffline,[string]$ExpectedSha256,[string]$PerformanceReport,[int]$Trial=0)
$ErrorActionPreference='Stop'
$measure= -not [string]::IsNullOrEmpty($PerformanceReport)
if($measure -and ($ClientOffline -or $Trial -notin @(1,2,3) -or $env:GITHUB_SHA -notmatch '^[a-f0-9]{40}$' -or (Test-Path -LiteralPath $PerformanceReport))){throw 'Performance mode is scoped to a fresh hosted trial record'}
$exe=(Resolve-Path -LiteralPath $Exe).Path
$tempRoot=if($ClientOffline){[IO.Path]::GetTempPath()}else{$env:RUNNER_TEMP}
if(-not $tempRoot -or -not (Test-Path -LiteralPath $tempRoot -PathType Container)){throw 'Temp directory missing'}
function Assert-OfflineClient {
 $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
 $cpus=@(Get-CimInstance Win32_Processor -ErrorAction Stop)
 if($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or $cpus.Count -eq 0 -or @($cpus|Where-Object {$_.Architecture -ne 9}).Count -ne 0){throw 'Windows 11 x64 client required'}
 $principal=New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
 if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in a non-elevated standard-user session'}
 if(@(Get-NetAdapter -IncludeHidden -ErrorAction Stop|Where-Object {$_.Status -eq 'Up'}).Count -ne 0){throw 'Disconnect network in an isolated test VM first; script never changes network settings'}
 if(@(Get-NetRoute -ErrorAction Stop|Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')}).Count -ne 0){throw 'Default network route remains'}
 return [int]$os.BuildNumber
}
$clientBuild=0
if($ClientOffline){
 if($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$'){throw 'Exact CI executable SHA-256 required'}
 $clientBuild=Assert-OfflineClient
}
# Bound the input before allocation; this harness only admits small preview EXEs.
$sourceItem=Get-Item -LiteralPath $exe
if($sourceItem.PSIsContainer -or ($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $sourceItem.Length -lt 64 -or $sourceItem.Length -ge 8MB){throw 'Preview source size or type'}
$bytes=[IO.File]::ReadAllBytes($exe)
if($bytes.Length -ne $sourceItem.Length){throw 'Preview source size changed'}
if($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes,0) -ne 0x5a4d){throw 'DOS header'}
$off=[BitConverter]::ToInt32($bytes,0x3c)
if($off -lt 64 -or $off -gt ($bytes.Length-96) -or [BitConverter]::ToUInt32($bytes,$off) -ne 0x4550){throw 'PE header'}
$optional=$off+24
$flags=[BitConverter]::ToUInt16($bytes,$optional+70)
if([BitConverter]::ToUInt16($bytes,$off+4) -ne 0x8664 -or [BitConverter]::ToUInt16($bytes,$optional) -ne 0x20b -or [BitConverter]::ToUInt16($bytes,$optional+68) -ne 2 -or ($flags -band 0x4160) -ne 0x4160){throw 'x64 GUI PE mitigations'}
# Bind the parsed bytes and the identity used for the later copy.
$alg=[Security.Cryptography.SHA256]::Create()
try{$hash=([BitConverter]::ToString($alg.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$alg.Dispose()}
if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){throw 'Preview source changed during validation'}
function Assert-PreviewCopy([string]$Path,[long]$Length,[string]$Digest){
 $item=Get-Item -LiteralPath $Path
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $Length){throw 'Preview copy size or type'}
 if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Digest){throw 'Preview copy digest'}
}
if($ClientOffline){
 if($hash -ne $ExpectedSha256.ToLowerInvariant()){throw 'Executable SHA-256 mismatch'}
 Write-Output "CLIENT_PRECHECK build=$clientBuild sha256=$hash x64=1 active_adapters=0 default_routes=0 elevated=0"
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
 [StructLayout(LayoutKind.Sequential)] public struct MemoryCounters {
   public uint cb, faults;
   public UIntPtr peakWorking, working, peakPagedPool, pagedPool, peakNonPagedPool, nonPagedPool, pagefile, peakPagefile, privateUsage;
 }
 [DllImport("psapi.dll", SetLastError=true)] static extern bool GetProcessMemoryInfo(IntPtr process, ref MemoryCounters counters, uint size);
 public static ulong[] Memory(IntPtr process) {
   var m=new MemoryCounters(); m.cb=(uint)Marshal.SizeOf(typeof(MemoryCounters));
   if(!GetProcessMemoryInfo(process,ref m,m.cb))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
   return new ulong[]{m.privateUsage.ToUInt64(),m.peakPagefile.ToUInt64(),m.working.ToUInt64(),m.peakWorking.ToUInt64()};
 }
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
 // Native common-dialog file-type control (cmb1); reject ambiguity.
 public static IntPtr FileTypeCombo(IntPtr dialog){
   IntPtr found=IntPtr.Zero;int count=0;
   EnumChildWindows(dialog,(h,l)=>{
     if(GetDlgCtrlID(h)==0x470 && ClassName(h)=="ComboBox" && IsWindowVisible(h) && IsWindowEnabled(h)){found=h;++count;}
     return true;
   },IntPtr.Zero);
   return count==1?found:IntPtr.Zero;
 }
 public static bool DumpTypeIs(IntPtr dialog,IntPtr combo,int index){
   if(index<0||index>3||combo==IntPtr.Zero||FileTypeCombo(dialog)!=combo||GetParent(combo)!=dialog)return false;
   UIntPtr result;
   return Message(combo,0x146,UIntPtr.Zero,IntPtr.Zero,2,3000,out result)!=IntPtr.Zero&&result.ToUInt64()==4
       && Message(combo,0x157,UIntPtr.Zero,IntPtr.Zero,2,3000,out result)!=IntPtr.Zero&&result.ToUInt64()==0
       && Message(combo,0x147,UIntPtr.Zero,IntPtr.Zero,2,3000,out result)!=IntPtr.Zero&&result.ToUInt64()==(ulong)index;
 }
 public static bool ChooseDumpType(IntPtr dialog,IntPtr combo,int index){
   if(index<1||index>3||!DumpTypeIs(dialog,combo,0))return false;
   // Drive the native closed combo's arrow-key handling. CB_SETCURSEL
   // changes the selection without the control's own notification, and
   // a manually synthesized parent WM_COMMAND did not commit the filter
   // in the hosted common dialog. No global input or app test hook.
   for(int step=1;step<=index;++step){
     UIntPtr result;
     if(Message(combo,0x100,new UIntPtr(0x28u),new IntPtr(0x01500001),2,3000,out result)==IntPtr.Zero)return false;
     if(Message(combo,0x101,new UIntPtr(0x28u),new IntPtr(unchecked((int)0xc1500001u)),2,3000,out result)==IntPtr.Zero)return false;
     if(!DumpTypeIs(dialog,combo,step))return false;
   }
   return true;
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
if($measure){
 $large=Join-Path $fixture 'large-untrusted.bin'
 $data=New-Object byte[] (8*1024*1024);$data[0]=0xe9
 [IO.File]::WriteAllBytes($large,$data);$data=$null
}
$copy=Join-Path $dir 'THERMION-Offline-Preview.exe'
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
 $whole=[Diagnostics.Stopwatch]::StartNew()
 $browse=[PreviewProbe]::GetDlgItem($h,107)
 if((Status $h) -like "*$expected*"){throw 'Stale outcome would make this review ambiguous'}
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
 if($measure){return [ordered]@{dialogAndReviewMs=[math]::Round($whole.Elapsed.TotalMilliseconds,3);submitToResultMs=[math]::Round($clock.Elapsed.TotalMilliseconds,3)}}
}
# Hosted non-benchmark only: exercise the shipped UI, not an application test hook.
function Open-CrashDialog([IntPtr]$h){
 $crash=[PreviewProbe]::GetDlgItem($h,108)
 if($crash -eq [IntPtr]::Zero -or -not [PreviewProbe]::IsWindowEnabled($crash) -or -not [PreviewProbe]::Post($h,0x111,[UIntPtr]108,$crash)){throw 'Diagnostic browse notification failed'}
 $clock=[Diagnostics.Stopwatch]::StartNew()
 while($clock.ElapsedMilliseconds -lt 15000){
   if($proc.HasExited){throw 'Preview exited during diagnostic selection'}
   $dialog=[PreviewProbe]::OwnedDialog($h,[uint32]$proc.Id)
   if($dialog -ne [IntPtr]::Zero -and [PreviewProbe]::FileNameEdit($dialog) -ne [IntPtr]::Zero -and [PreviewProbe]::FileTypeCombo($dialog) -ne [IntPtr]::Zero){return $dialog}
   Start-Sleep -Milliseconds 100
 }
 throw 'Diagnostic native dialog controls not found'
}
function Assert-CrashIdle([IntPtr]$h){
 foreach($id in @(107,108)){
   $control=[PreviewProbe]::GetDlgItem($h,$id)
   if($control -eq [IntPtr]::Zero -or -not [PreviewProbe]::IsWindowEnabled($control)){throw 'Diagnostic intake did not return to idle'}
 }
 foreach($id in @(103,104)){
   $control=[PreviewProbe]::GetDlgItem($h,$id)
   if($control -eq [IntPtr]::Zero -or [PreviewProbe]::IsWindowEnabled($control)){throw 'Unexpected review/cancel authority after diagnostic'}
 }
}
# Only fixed state labels are emitted. Never log the native status buffer,
# file name, path, payload, or dialog text (even on a failed test).
function Crash-Observation([string]$shown){
 if($shown.Contains('Selection rejected')){
   foreach($issue in @(
      @('diagnostic dialog failed','dialog'),
      @('choose a diagnostic format','profile'),
      @('single diagnostic path required','shape'),
      @('diagnostic dialog offsets inconsistent','offsets'),
      @('diagnostic path not permitted','path'),
      @('diagnostic request unavailable','unavailable')
   )){
     if($shown.Contains($issue[0])){return ('selection_'+$issue[1])}
   }
   return 'selection_rejected'
 }
 if($shown.Contains('Review request queued')){return 'queued'}
 if($shown.Contains('Review pending')){return 'working'}
 if($shown.Contains('Request retired')){return 'retired'}
 foreach($entry in @(
   @('Local crash dump: ELF32 + CRC32','crc32'),
   @('Local crash dump: ELF32 + SHA-256','sha256'),
   @('Local crash dump: ELF32','elf'),
   @('Local crash dump: Checksum mismatch','checksum_mismatch'),
   @('Local crash dump: Malformed structure','malformed'),
   @('Local crash dump: Unsupported or review unavailable','unsupported'),
   @('Local crash dump: Size limit','too_large'),
   @('Local crash dump: Empty','empty'),
   @('Local crash dump: Cancelled','cancelled'),
   @('Package catalog mismatch','package_catalog_mismatch'),
   @('Local capture rejected','package_capture_rejected'),
   @('Request finished; not trust evidence','finished_no_summary')
  )){
   if($shown.Contains($entry[0])){return $entry[1]}
 }
 return 'other'
}
function Select-Crash([IntPtr]$h,[string]$file,[int]$index,[string]$expected,[string]$required,[string]$case){
 if($case -notin @('raw','crc','sha','bad_crc','truncated','wrong_profile')){throw 'Unknown diagnostic fixture case'}
 Write-Output "F044_PROCESS_CASE_BEGIN case=$case filter=$index"
 $prior=Crash-Observation (Status $h)
 if((Status $h).Contains($expected)){throw 'Stale diagnostic outcome would make review ambiguous'}
 Assert-CrashIdle $h
 $dialog=Open-CrashDialog $h
 $combo=[PreviewProbe]::FileTypeCombo($dialog)
 if(-not [PreviewProbe]::ChooseDumpType($dialog,$combo,$index)){throw "Native diagnostic keyboard selection failed case=$case"}
 Write-Output "F044_PROCESS_FILTER_SELECTED case=$case index=$index"
 $edit=[PreviewProbe]::FileNameEdit($dialog)
 if($edit -eq [IntPtr]::Zero){throw 'Diagnostic filename control missing after filter change'}
 $res=[UIntPtr]::Zero;$name=New-Object Text.StringBuilder 1024
 [void]$name.Append($file)
 if([PreviewProbe]::Text($edit,12,[UIntPtr]::Zero,$name,2,3000,[ref]$res) -eq [IntPtr]::Zero -or $res -eq [UIntPtr]::Zero){throw 'Diagnostic filename edit failed'}
 # A filename edit can reconfigure the native dialog. Recheck the same
 # explicit selection immediately before OK; no implicit extension fallback.
 if(-not [PreviewProbe]::DumpTypeIs($dialog,$combo,$index)){throw "Diagnostic filter changed before confirmation case=$case"}
 $ok=[PreviewProbe]::GetDlgItem($dialog,1)
 if($ok -eq [IntPtr]::Zero -or -not [PreviewProbe]::Post($dialog,0x111,[UIntPtr]1,$ok)){throw 'Diagnostic dialog OK failed'}
 $clock=[Diagnostics.Stopwatch]::StartNew();$accepted=$false
 $observed='not_observed';$dialogOpen=$true;$ready=$false
 while($clock.ElapsedMilliseconds -lt 15000){
   if($proc.HasExited){throw 'Preview exited during diagnostic worker'}
   $dialogOpen=[PreviewProbe]::OwnedDialog($h,[uint32]$proc.Id) -ne [IntPtr]::Zero
   $ready=[PreviewProbe]::IsWindowEnabled([PreviewProbe]::GetDlgItem($h,108))
   if(-not $dialogOpen){
     $shown=Status $h
     $observed=Crash-Observation $shown
   }
   if(-not $dialogOpen -and $ready){
     # A different terminal state is a real test failure, not a reason to
     # extend the timeout. Distinguish it from an unchanged preceding result.
     if($observed -ne $prior -and $observed -notin @('queued','working','other') -and -not $shown.Contains($expected)){
       throw "Diagnostic unexpected terminal state case=$case observed=$observed"
     }
     if($shown.Contains($expected)){
       if($required -and -not $shown.Contains($required)){throw 'Diagnostic aggregate/disclaimer missing'}
       if($shown.Contains($file) -or $shown.Contains([IO.Path]::GetFileName($file)) -or $shown.Contains('12345678') -or $shown.Contains('3fc80000')){throw 'Diagnostic raw payload/path exposed'}
       if(-not $required -and ($shown.Contains('Declared B:') -or $shown.Contains('Load / note segments / notes:'))){throw 'Failure retained diagnostic counters'}
       $accepted=$true;break
     }
   }
   Start-Sleep -Milliseconds 100
 }
 if(-not $accepted){throw "Diagnostic worker result not displayed case=$case prior=$prior observed=$observed dialog_open=$dialogOpen ready=$ready"}
 Assert-CrashIdle $h
 Write-Output "F044_PROCESS_CASE_PASS case=$case observed=$observed"
}
function Cancel-CrashDialog([IntPtr]$h){
 $before=Status $h
 $dialog=Open-CrashDialog $h
 $cancel=[PreviewProbe]::GetDlgItem($dialog,2)
 if($cancel -eq [IntPtr]::Zero -or -not [PreviewProbe]::Post($dialog,0x111,[UIntPtr]2,$cancel)){throw 'Diagnostic dialog cancel failed'}
 $clock=[Diagnostics.Stopwatch]::StartNew()
 while($clock.ElapsedMilliseconds -lt 15000){
   if($proc.HasExited){throw 'Preview exited during dialog cancellation'}
   if([PreviewProbe]::OwnedDialog($h,[uint32]$proc.Id) -eq [IntPtr]::Zero){
     Assert-CrashIdle $h
     if((Status $h) -cne $before){throw 'Cancelled dialog changed prior result'}
     return
   }
   Start-Sleep -Milliseconds 100
 }
 throw 'Diagnostic dialog cancellation timeout'
}
function Measure-Idle([string]$Phase){
 # Actual elapsed time; CPU percentage normalized to one logical processor.
 # Avoid window messages during the idle measurement.
 Start-Sleep -Seconds 2
 $proc.Refresh()
 $startCpu=$proc.TotalProcessorTime.TotalMilliseconds
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $samples=@()
 for($i=0;$i -le 20;++$i){
   if($i -ne 0){Start-Sleep -Seconds 1}
   $proc.Refresh();if($proc.HasExited){throw 'Preview exited during measurement'}
   $m=[PreviewProbe]::Memory($proc.Handle)
   if($m[0] -eq 0 -or $m[1] -lt $m[0]){throw 'Invalid memory counters'}
   $samples+=[ordered]@{privateBytes=$m[0];peakPrivateCommitBytes=$m[1];workingSetBytes=$m[2];peakWorkingSetBytes=$m[3];threads=$proc.Threads.Count;handles=$proc.HandleCount}
 }
 $cpu=$proc.TotalProcessorTime.TotalMilliseconds-$startCpu
 $ms=$clock.Elapsed.TotalMilliseconds
 if($ms -lt 20000 -or $cpu -lt 0){throw 'Invalid idle interval'}
 $max=($samples|ForEach-Object {$_.privateBytes}|Measure-Object -Maximum).Maximum
 return [ordered]@{phase=$Phase;elapsedMs=[math]::Round($ms,3);cpuMs=[math]::Round($cpu,3);cpuOneCorePercent=[math]::Round(100*$cpu/$ms,6);privateMaxBytes=[long]$max;privateBudgetMet=($max -lt 20000000);cpuBudgetMet=(100*$cpu/$ms -lt 1);samples=$samples}
}
try {
 # The exact copy must be verified before any launch, not only on exit.
 Copy-Item -LiteralPath $exe -Destination $copy
 Assert-PreviewCopy $copy $bytes.Length $hash
 # Negative tests are hosted-only and touch a separate inert data fixture.
 # Never mutate the actual executable or the clean-client kit.
 if(-not $ClientOffline){
   $probe=Join-Path $fixture 'copy-identity-test.dat'
   [IO.File]::WriteAllBytes($probe,[byte[]](1,2,3,4))
   $probeHash=(Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
   Assert-PreviewCopy $probe 4 $probeHash
   $denials=0
   [IO.File]::WriteAllBytes($probe,[byte[]](1,2,3,5))
   try{Assert-PreviewCopy $probe 4 $probeHash}catch{if($_.Exception.Message -cne 'Preview copy digest'){throw};++$denials}
   [IO.File]::WriteAllBytes($probe,[byte[]](1,2,3))
   try{Assert-PreviewCopy $probe 4 $probeHash}catch{if($_.Exception.Message -cne 'Preview copy size or type'){throw};++$denials}
   if($denials -ne 2){throw 'Preview identity negative fixture survived'}
   Remove-Item -LiteralPath $probe -Force
   Write-Output 'PREVIEW_COPY_IDENTITY_SELF_TEST_PASS positive=1 denials=2'
 }
 $env:PATH="$env:SystemRoot\System32;$env:SystemRoot"
 Assert-PreviewCopy $copy $bytes.Length $hash
 Write-Output "PREVIEW_COPY_IDENTITY_PRELAUNCH_PASS bytes=$($bytes.Length) sha256=$hash"
 $watch=[Diagnostics.Stopwatch]::StartNew()
 $proc=Start-Process -FilePath $copy -WorkingDirectory $dir -PassThru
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
 if($measure){$startupMs=[math]::Round($watch.Elapsed.TotalMilliseconds,3);$beforeIdle=Measure-Idle 'startup_idle'}
 $smallReview=Select-Local $h $good 'Package catalog mismatch'
 if(-not $ClientOffline -and -not $measure){
   # Verify classifier ordering on synthetic strings before any diagnostic UI actions.
   $stateChecks=@(
     @('Local crash dump: ELF32 + CRC32','crc32'),
     @('Local crash dump: ELF32 + SHA-256','sha256'),
     @('Local crash dump: ELF32','elf'),
     @('Selection rejected','selection_rejected'),
     @('Selection rejected — diagnostic dialog failed','selection_dialog'),
     @('Selection rejected — choose a diagnostic format','selection_profile'),
     @('Selection rejected — single diagnostic path required','selection_shape'),
     @('Selection rejected — diagnostic dialog offsets inconsistent','selection_offsets'),
     @('Selection rejected — diagnostic path not permitted','selection_path'),
     @('Selection rejected — diagnostic request unavailable','selection_unavailable'),
     @('Review pending','working'),
     @('Local crash dump: Unsupported or review unavailable','unsupported'),
     @('unrecognized synthetic status','other')
   )
   foreach($check in $stateChecks){if((Crash-Observation $check[0]) -cne $check[1]){throw 'Diagnostic observation classifier self-test'}}
   Write-Output "F044_PROCESS_OBSERVATION_SELF_TEST_PASS cases=$($stateChecks.Count)"
   # Synthetic fixture bytes match the existing independently assembled host
   # parser vectors. No real crash dump, firmware or external input.
   $elfPath=Join-Path $fixture 'synthetic-core.elf'
   $crcPath=Join-Path $fixture 'synthetic-crc.dump'
   $shaPath=Join-Path $fixture 'synthetic-sha.dump'
   $badPath=Join-Path $fixture 'synthetic-bad.dump'
   $shortPath=Join-Path $fixture 'synthetic-short.elf'
   $raw=[byte[]](0x7f,0x45,0x4c,0x46,0x01,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0xf3,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x20,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x74,0x00,0x00,0x00,0x00,0x00,0xc8,0x3f,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x78,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x54,0x53,0x54,0x00,0x78,0x56,0x34,0x12)
   $crcData=[byte[]](0xc4,0x00,0x00,0x00,0x02,0x01,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x65,0x00,0x00,0x00,0x7f,0x45,0x4c,0x46,0x01,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0xf3,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x20,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x74,0x00,0x00,0x00,0x00,0x00,0xc8,0x3f,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x78,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x54,0x53,0x54,0x00,0x78,0x56,0x34,0x12,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xc9,0x8d,0x85,0x3b)
   $shaData=[byte[]](0xe0,0x00,0x00,0x00,0x03,0x01,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x65,0x00,0x00,0x00,0x7f,0x45,0x4c,0x46,0x01,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0xf3,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x20,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x74,0x00,0x00,0x00,0x00,0x00,0xc8,0x3f,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x78,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x54,0x53,0x54,0x00,0x78,0x56,0x34,0x12,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xb5,0x0d,0xfb,0xa2,0xb2,0x49,0x37,0xe2,0x5b,0xa8,0x4b,0x22,0x8b,0xf1,0x93,0xc9,0x1d,0x5a,0x56,0xcf,0x14,0xa6,0x70,0x87,0x36,0x4d,0xec,0x5c,0x7b,0x2c,0xb1,0x22)
   [IO.File]::WriteAllBytes($elfPath,$raw)
   [IO.File]::WriteAllBytes($crcPath,$crcData)
   [IO.File]::WriteAllBytes($shaPath,$shaData)
   $crcData[160]=$crcData[160] -bxor 1
   [IO.File]::WriteAllBytes($badPath,$crcData)
   [IO.File]::WriteAllBytes($shortPath,[byte[]]($raw[0..138]))
   $identities=@{}
   foreach($file in @($elfPath,$crcPath,$shaPath,$badPath,$shortPath)){$identities[$file]=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash}
   Select-Crash $h $elfPath 1 'Local crash dump: ELF32' 'Declared B: 140' 'raw'
   if(-not (Status $h).Contains('structure only; cause not verified') -or -not (Status $h).Contains('Load / note segments / notes: 1 / 1 / 1')){throw 'Raw ELF summary mismatch'}
   Select-Crash $h $crcPath 2 'Local crash dump: ELF32 + CRC32' 'Declared B: 196' 'crc'
   Select-Crash $h $shaPath 3 'Local crash dump: ELF32 + SHA-256' 'Declared B: 224' 'sha'
   Select-Crash $h $badPath 2 'Local crash dump: Checksum mismatch' '' 'bad_crc'
   Select-Crash $h $shortPath 1 'Local crash dump: Malformed structure' '' 'truncated'
   Select-Crash $h $elfPath 2 'Local crash dump: Unsupported or review unavailable' '' 'wrong_profile'
   Cancel-CrashDialog $h
   foreach($file in $identities.Keys){if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $identities[$file]){throw 'Diagnostic input modified'}}
   Write-Output "F044_HOSTED_PROCESS_PASS positive=3 denials=3 dialog_cancel=1 input_hashes=5 no_package_authority=1 sha256=$hash"
 }
 $language=[PreviewProbe]::GetDlgItem($h,102);$result=[UIntPtr]::Zero
 if([PreviewProbe]::Message($h,0x111,[UIntPtr]102,$language,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Language notification timeout'}
 $turkishStartup=[regex]::Unescape('ba\u015flang\u0131\u00e7 testi ba\u015far\u0131l\u0131')
 if((Status $h) -notlike "*$turkishStartup*"){throw 'Turkish status missing'}
 $archiveReview=Select-Local $h $archive ([regex]::Unescape('Dosya okuma g\u00fcvenlik kontrol\u00fc ba\u015far\u0131s\u0131z'))
 if($measure){
   # Force a distinct preceding result, so the previous archive rejection
   # cannot satisfy the new large-input outcome check.
   $resetReview=Select-Local $h $good ([regex]::Unescape('Paket katalogla e\u015fle\u015fmedi'))
   $largeReview=Select-Local $h $large ([regex]::Unescape('Dosya okuma g\u00fcvenlik kontrol\u00fc ba\u015far\u0131s\u0131z'))
   $afterIdle=Measure-Idle 'post_review_idle'
   $lastMemory=[PreviewProbe]::Memory($proc.Handle)
 }
 if([PreviewProbe]::Message($h,0x10,[UIntPtr]::Zero,[IntPtr]::Zero,2,3000,[ref]$result) -eq [IntPtr]::Zero){throw 'Close notification timeout'}
 if(-not $proc.WaitForExit(10000) -or $proc.ExitCode -ne 0){throw 'Preview did not exit cleanly'}
 $files=@(Get-ChildItem -LiteralPath $dir -Force)
 if($files.Count -ne 1 -or $files[0].Name -ne 'THERMION-Offline-Preview.exe'){throw 'Unexpected sidecar'}
 Assert-PreviewCopy $copy $bytes.Length $hash
 if($measure){
   $record=[ordered]@{schema=1;scope='P06-03_PREPARATION_ONLY';commit=$env:GITHUB_SHA;trial=$Trial;runner='windows-2022';image=$env:ImageVersion;exeSha256=$hash;exeBytes=$bytes.Length;startupMs=$startupMs;idle=@($beforeIdle,$afterIdle);reviews=@($smallReview,$archiveReview,$resetReview,$largeReview);largeSyntheticBytes=8388608;largeOutcome='capture_rejected';peakPrivateCommitBytes=$lastMemory[1];peakWorkingSetBytes=$lastMemory[3];exitCode=0;sidecars=0;actualClientRuns=0;physicalAccess=$false;embeddedFactoryData=$false}
   $record|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $PerformanceReport -Encoding utf8
   Write-Output "P06_03_TRIAL trial=$Trial sha256=$hash bytes=$($bytes.Length) startup_ms=$startupMs idle_private=$($beforeIdle.privateMaxBytes) idle_cpu=$($beforeIdle.cpuOneCorePercent) post_private=$($afterIdle.privateMaxBytes) post_cpu=$($afterIdle.cpuOneCorePercent) peak_private=$($lastMemory[1]) peak_working=$($lastMemory[3]) large_review_ms=$($largeReview.submitToResultMs)"
 }
 if($ClientOffline){
   if((Assert-OfflineClient) -ne $clientBuild){throw 'Client profile changed'}
   Write-Output "P06_01_CLIENT_SMOKE_PASS build=$clientBuild bytes=$($bytes.Length) sha256=$hash single_file=1 startup_self_test=1 languages=2 worker_reviews=2 exit=0 sidecars=0 native_device_calls=0"
   Write-Output 'Fresh VM baseline, supported build, offline isolation and standard-user status require independent local evidence; adapter and route checks alone do not certify isolation.'
 }else{
   Write-Output "P06_01_PORTABLE_HOST_PASS bytes=$($bytes.Length) sha256=$hash direct_imports=$($dlls.Count) single_file=1 startup_self_test=1 languages=2 worker_reviews=$(if($measure){4}else{2}) catalog_rejected=$(if($measure){2}else{1}) capture_rejected=$(if($measure){2}else{1}) exit=0 sidecars=0 native_device_calls=0"
 }
}finally{
 $env:PATH=$oldPath
 if($null -ne $proc){if(-not $proc.HasExited){$proc.Kill();$proc.WaitForExit()};$proc.Dispose()}
 Remove-Item -LiteralPath $dir -Recurse -Force
 Remove-Item -LiteralPath $fixture -Recurse -Force
}
