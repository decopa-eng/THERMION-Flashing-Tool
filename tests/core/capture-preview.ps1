# Hosted, synthetic, application-window-only visual evidence. No desktop capture.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
   $env:GITHUB_REPOSITORY -ne 'decopa-eng/THERMION-Flashing-Tool' -or
   $env:GITHUB_REF -ne 'refs/heads/main' -or $env:GITHUB_EVENT_NAME -eq 'pull_request' -or
   $env:GITHUB_SHA -notmatch '^[a-f0-9]{40}$'){throw 'Hosted main-branch visual evidence only'}
$artifact=Join-Path $env:RUNNER_TEMP 'thermion-preview-ci-artifact'
$source=Join-Path $artifact 'THERMION-Offline-Preview.exe'
$receipt=Get-Content -Raw -LiteralPath (Join-Path $artifact 'preview-identity.json')|ConvertFrom-Json
$hash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
if($receipt.commit -ne $env:GITHUB_SHA -or $receipt.sha256 -ne $hash -or
   $receipt.scope -ne 'CI_OFFLINE_DEVELOPMENT_PREVIEW_NOT_RELEASE' -or
   $receipt.physicalAccess -ne $false -or $receipt.embeddedFactoryData -ne $false -or
   $receipt.bytes -ne (Get-Item -LiteralPath $source).Length){throw 'Preview receipt mismatch'}
$names=@('preview-en.png','preview-tr.png','visual-identity.json')
foreach($name in $names){if(Test-Path -LiteralPath (Join-Path $artifact $name)){throw 'Existing visual output'}}
$dir=Join-Path $env:RUNNER_TEMP ('thermion-visual-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir|Out-Null
$proc=$null
# Only explicitly typed capture-backend failures may be optional. PowerShell
# wraps managed exceptions; inspect a bounded inner chain, never message-match.
function Capture-UnavailableReason([Exception]$ErrorObject){
 for($depth=0;$null -ne $ErrorObject -and $depth -lt 8;++$depth){
   if($ErrorObject.GetType().FullName -ceq 'ThermionCaptureUnavailable'){
     if($ErrorObject.Message -cin @('PRINTWINDOW_UNAVAILABLE','INCOMPLETE_CAPTURE')){return $ErrorObject.Message}
     return $null
   }
   $ErrorObject=$ErrorObject.InnerException
 }
 return $null
}
$result=[ordered]@{schema=1;scope='HOSTED_WINDOW_VISUAL_PREPARATION_ONLY';commit=$env:GITHUB_SHA;exeSha256=$hash;status='UNAVAILABLE';capture='PrintWindow owned application HWND only';ownerVisualAccepted=$false;cleanWindows11Verified=$false;physicalAccess=$false;images=@()}
try{
 Add-Type -AssemblyName System.Drawing
 Add-Type -ReferencedAssemblies 'System.Drawing' -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
public sealed class ThermionCaptureUnavailable : Exception {
 public ThermionCaptureUnavailable(string reason) : base(reason) {}
}
public static class ThermionVisual {
 [StructLayout(LayoutKind.Sequential)] struct Rect {public int L,T,R,B;}
 // Read-only policy observation of the child launched by this hosted test.
 // Microsoft PROCESS_MITIGATION_POLICY: DEP=0, ASLR=1, CFG=7.
 [StructLayout(LayoutKind.Sequential)] struct DepPolicy {public uint Flags;public byte Permanent;}
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetProcessId(IntPtr process);
 [DllImport("kernel32.dll",EntryPoint="GetProcessMitigationPolicy",SetLastError=true)]
 static extern bool QueryDep(IntPtr process,int policy,out DepPolicy buffer,UIntPtr length);
 [DllImport("kernel32.dll",EntryPoint="GetProcessMitigationPolicy",SetLastError=true)]
 static extern bool QueryFlags(IntPtr process,int policy,out uint flags,UIntPtr length);
 public static bool ExpectedPolicies(uint dep,uint aslr,uint cfg) {
   return (dep&1u)==1u && (aslr&5u)==5u && (cfg&1u)==1u;
 }
 public static uint[] Mitigations(IntPtr process,IntPtr window,uint pid) {
   Owned(window,pid);
   if(process==IntPtr.Zero||GetProcessId(process)!=pid)throw new InvalidOperationException("Mitigation process identity");
   DepPolicy dep;uint aslr,cfg;
   if(Marshal.SizeOf(typeof(DepPolicy))!=8)throw new InvalidOperationException("DEP layout");
   if(!QueryDep(process,0,out dep,(UIntPtr)8))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
   if(!QueryFlags(process,1,out aslr,(UIntPtr)4))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
   if(!QueryFlags(process,7,out cfg,(UIntPtr)4))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
   if(!ExpectedPolicies(dep.Flags,aslr,cfg))throw new InvalidOperationException("Expected runtime mitigation absent");
   return new uint[]{dep.Flags,dep.Permanent,aslr,cfg};
 }
 [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h,out Rect r);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
 [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h,IntPtr dc,uint flags);
 [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h,int id);
 [DllImport("user32.dll",CharSet=CharSet.Unicode,EntryPoint="SendMessageTimeoutW")]
 static extern IntPtr ReadText(IntPtr h,uint msg,UIntPtr w,StringBuilder b,uint flags,uint ms,out UIntPtr result);
 [DllImport("user32.dll",EntryPoint="SendMessageTimeoutW")]
 static extern IntPtr Message(IntPtr h,uint msg,UIntPtr w,IntPtr l,uint flags,uint ms,out UIntPtr result);
 static void Owned(IntPtr h,uint pid) {
   uint actual;
   if(h==IntPtr.Zero||GetWindowThreadProcessId(h,out actual)==0||actual!=pid||
      !IsWindowVisible(h)||IsIconic(h))throw new InvalidOperationException("Window identity or state");
 }
 public static string Text(IntPtr parent,uint pid,int id) {
   Owned(parent,pid);
   var child=GetDlgItem(parent,id);uint actual;
   if(child==IntPtr.Zero||GetWindowThreadProcessId(child,out actual)==0||actual!=pid)throw new InvalidOperationException("Child identity");
   var b=new StringBuilder(8192);UIntPtr result;
   if(ReadText(child,13,(UIntPtr)8192,b,2,3000,out result)==IntPtr.Zero)throw new InvalidOperationException("Child text timeout");
   return b.ToString();
 }
 public static void Language(IntPtr h,uint pid) {
   Owned(h,pid);var child=GetDlgItem(h,102);uint actual;UIntPtr result;
   if(child==IntPtr.Zero||GetWindowThreadProcessId(child,out actual)==0||actual!=pid||
      Message(h,0x111,(UIntPtr)102,child,2,3000,out result)==IntPtr.Zero)throw new InvalidOperationException("Language notification");
 }
 public static int[] Capture(IntPtr h,uint pid,string path) {
   Owned(h,pid);Rect r;
   if(!GetWindowRect(h,out r))throw new InvalidOperationException("Window bounds");
   int w=r.R-r.L, ht=r.B-r.T;
   if(w<400||ht<300||w>2000||ht>1600)throw new InvalidOperationException("Capture dimensions");
   using(var bmp=new Bitmap(w,ht,PixelFormat.Format32bppRgb)){
     using(var g=Graphics.FromImage(bmp)){
       g.Clear(Color.Black);
       var dc=g.GetHdc();bool ok;
       try{ok=PrintWindow(h,dc,2);}finally{g.ReleaseHdc(dc);}
       if(!ok)throw new ThermionCaptureUnavailable("PRINTWINDOW_UNAVAILABLE");
     }
     int cyan=0,amber=0;var colors=new System.Collections.Generic.HashSet<int>();
     // Bounded nonblank/brand signal only; not pixel-perfect visual acceptance.
     for(int y=0;y<ht;y+=2)for(int x=0;x<w;x+=2){
       var c=bmp.GetPixel(x,y);
       colors.Add((c.R>>4)*256+(c.G>>4)*16+(c.B>>4));
       if(c.R<100&&c.G>120&&c.B>120)cyan++;
       if(c.R>160&&c.G>65&&c.G<220&&c.B<110)amber++;
     }
     if(colors.Count<24||cyan<12||amber<12)throw new ThermionCaptureUnavailable("INCOMPLETE_CAPTURE");
     bmp.Save(path,ImageFormat.Png);
     return new int[]{w,ht,colors.Count,cyan,amber};
   }
 }
}
'@
 # Verify fail-closed classification before launching the application.
 $optional=[ThermionCaptureUnavailable]::new('PRINTWINDOW_UNAVAILABLE')
 $wrapped=[InvalidOperationException]::new('wrapped',$optional)
 $blank=[ThermionCaptureUnavailable]::new('INCOMPLETE_CAPTURE')
 $unexpected=[ThermionCaptureUnavailable]::new('UNREVIEWED_REASON')
 $lookalike=[InvalidOperationException]::new('PRINTWINDOW_UNAVAILABLE')
 $identity=[InvalidOperationException]::new('Window identity or state')
 if((Capture-UnavailableReason $optional) -cne 'PRINTWINDOW_UNAVAILABLE' -or
    (Capture-UnavailableReason $wrapped) -cne 'PRINTWINDOW_UNAVAILABLE' -or
    (Capture-UnavailableReason $blank) -cne 'INCOMPLETE_CAPTURE' -or
    $null -ne (Capture-UnavailableReason $unexpected) -or
    $null -ne (Capture-UnavailableReason $lookalike) -or
    $null -ne (Capture-UnavailableReason $identity)){throw 'Visual failure classification self-test'}
 Write-Output 'BRAND_VISUAL_CLASSIFICATION_PASS optional=3 denied=3'
 # Test policy interpretation independently of actual OS queries.
 if(-not [ThermionVisual]::ExpectedPolicies(1,5,1) -or
    -not [ThermionVisual]::ExpectedPolicies(3,15,7)){throw 'Mitigation positive fixture'}
 foreach($case in @(@{d=0;a=5;c=1},@{d=1;a=4;c=1},@{d=1;a=1;c=1},@{d=1;a=5;c=0},@{d=2;a=5;c=2})){
   if([ThermionVisual]::ExpectedPolicies($case.d,$case.a,$case.c)){throw 'Mitigation negative fixture'}
 }
 Write-Output 'HOST_MITIGATION_POLICY_SELF_TEST_PASS positive=2 denials=5'
 $copy=Join-Path $dir 'THERMION-Offline-Preview.exe'
 Copy-Item -LiteralPath $source -Destination $copy
 if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash){throw 'Copy identity'}
 $proc=Start-Process -FilePath $copy -WorkingDirectory $dir -PassThru
 $watch=[Diagnostics.Stopwatch]::StartNew();$window=[IntPtr]::Zero
 while($watch.ElapsedMilliseconds -lt 20000){
   $proc.Refresh();if($proc.HasExited){throw 'Preview exited'}
   $window=$proc.MainWindowHandle
   if($window -ne [IntPtr]::Zero -and $proc.MainWindowTitle -like '*Offline Preview*'){break}
   Start-Sleep -Milliseconds 100
 }
 if($window -eq [IntPtr]::Zero -or $proc.MainWindowTitle -notlike '*Offline Preview*'){throw 'Window readiness'}
 if([ThermionVisual]::Text($window,[uint32]$proc.Id,105) -notlike '*OFFLINE PREVIEW*startup self-test passed*no device access*'){throw 'Unexpected English startup status'}
 $modes=[ThermionVisual]::Mitigations($proc.Handle,$window,[uint32]$proc.Id)
 $result.runtimeMitigations=[ordered]@{scope='HOSTED_PROCESS_OBSERVATION_ONLY';depFlags=$modes[0];depPermanent=($modes[1] -ne 0);aslrFlags=$modes[2];cfgFlags=$modes[3];depEnabled=$true;bottomUpAslr=$true;highEntropyAslr=$true;cfgEnabled=$true}
 Write-Output "HOST_MITIGATION_POLICY_OBSERVED dep=$($modes[0]) permanent=$($modes[1]) aslr=$($modes[2]) cfg=$($modes[3]) exe_sha256=$hash"
 foreach($lang in @('en','tr')){
   if($lang -eq 'tr'){
     [ThermionVisual]::Language($window,[uint32]$proc.Id)
     $expected=[regex]::Unescape('ba\u015flang\u0131\u00e7 testi ba\u015far\u0131l\u0131')
     if([ThermionVisual]::Text($window,[uint32]$proc.Id,105) -notlike "*$expected*"){throw 'Unexpected Turkish startup status'}
   }
   Start-Sleep -Milliseconds 300
   $name="preview-$lang.png";$path=Join-Path $dir $name
   $m=[ThermionVisual]::Capture($window,[uint32]$proc.Id,$path)
   $bytes=(Get-Item -LiteralPath $path).Length
   if($bytes -lt 1024 -or $bytes -gt 8MB){throw 'PNG size'}
   $result.images+= [ordered]@{name=$name;language=$lang;width=$m[0];height=$m[1];quantizedColors=$m[2];cyanSamples=$m[3];amberSamples=$m[4];bytes=$bytes;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
 }
 if($result.images[0].sha256 -eq $result.images[1].sha256){throw 'Language screenshots identical'}
 foreach($image in $result.images){Copy-Item -LiteralPath (Join-Path $dir $image.name) -Destination (Join-Path $artifact $image.name)}
 $result.status='CAPTURED_NOT_OWNER_ACCEPTED'
 Write-Output "BRAND_VISUAL_CAPTURE_PASS images=2 exe_sha256=$hash"
}catch{
 # Never publish incomplete images. Identity, localization, setup, I/O and
 # all unexpected errors fail CI; only the two typed backend outcomes are optional.
 foreach($name in @('preview-en.png','preview-tr.png')){
   $path=Join-Path $artifact $name
   if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}
 }
 $result.images=@()
 $reason=Capture-UnavailableReason $_.Exception
 if($null -eq $reason){throw}
 $result.status='UNAVAILABLE'
 $result.reason=$reason
 Write-Output "BRAND_VISUAL_CAPTURE_UNAVAILABLE reason=$reason"
}finally{
 if($null -ne $proc){if(-not $proc.HasExited){$proc.Kill();$proc.WaitForExit()};$proc.Dispose()}
 Remove-Item -LiteralPath $dir -Recurse -Force
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $artifact 'visual-identity.json') -Encoding utf8
