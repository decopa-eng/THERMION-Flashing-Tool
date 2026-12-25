# P06-01 client evidence contract. No OS changes, network requests or device APIs.
Set-StrictMode -Version Latest
function Get-PreviewIdentity {
    [pscustomobject]@{
        Commit='035be32f5ba6ec09a5233e2c12dcff44c64d843a'
        Run=51858421858
        Artifact=17876413895
        Bytes=258048
        Sha256='cc19c242ca475c6fd4cdd9af856d83d9f80cda2390a1399824d702551b5b51e2'
        SmokeHashes=@('d357d85a117a0dac037abec31afa1eaf1cb61d39b1ad57c0412dfbb31f9d6596','afc69c2bd8c7f4dd2d81e027fe9a5a7fe420f03521270f2a1041db025df28ba2')
    }
}
function Get-BytesHash([byte[]]$Bytes) {
    $alg=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($alg.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $alg.Dispose() }
}
function Read-BoundedFile([string]$Path,[int]$Cap) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Input is not a regular file'}
    $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if($stream.Length -lt 1 -or $stream.Length -gt $Cap){throw 'Input length outside bound'}
        $data=New-Object byte[] ([int]$stream.Length)
        $offset=0
        while($offset -lt $data.Length){
            $got=$stream.Read($data,$offset,$data.Length-$offset)
            if($got -le 0){throw 'Short input read'}
            $offset+=$got
        }
        if($stream.ReadByte() -ne -1){throw 'Input grew during capture'}
        return ,$data
    } finally { $stream.Dispose() }
}
function Read-PreviewSnapshot([string]$Directory) {
    $root=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if(-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Artifact directory is not regular'}
    $id=Get-PreviewIdentity
    $exe=Read-BoundedFile (Join-Path $root.FullName 'THERMION-Offline-Preview.exe') $id.Bytes
    $script=Read-BoundedFile (Join-Path $root.FullName 'portable-smoke.ps1') 16384
    $json=Read-BoundedFile (Join-Path $root.FullName 'preview-identity.json') 4096
    $metadata=[Text.Encoding]::UTF8.GetString($json).TrimStart([char]0xfeff)|ConvertFrom-Json
    if($exe.Length -ne $id.Bytes -or (Get-BytesHash $exe) -cne $id.Sha256){throw 'Executable identity mismatch'}
    $scriptHash=Get-BytesHash $script
    if($scriptHash -cnotin $id.SmokeHashes){throw 'Verifier identity mismatch'}
    if($metadata.scope -cne 'CI_OFFLINE_DEVELOPMENT_PREVIEW_NOT_RELEASE' -or $metadata.commit -cne $id.Commit -or $metadata.runner -cne 'windows-2022' -or $metadata.sha256 -cne $id.Sha256 -or $metadata.bytes -ne $id.Bytes){throw 'CI identity metadata mismatch'}
    foreach($flag in @('physicalAccess','embeddedFactoryData','cleanWindows11Verified')){
        if($metadata.$flag -isnot [bool] -or $metadata.$flag){throw 'CI identity metadata scope mismatch'}
    }
    return [pscustomobject]@{Exe=$exe;Script=$script;ScriptHash=$scriptHash}
}
function Assert-ClientFacts($Facts) {
    if($Facts.ProductType -ne 1 -or $Facts.Build -lt 22000 -or $Facts.Architecture -cne 'x64' -or -not $Facts.Process64){throw 'Windows 11 x64 client required'}
    if($Facts.Sku -le 0 -or $Facts.Ubr -lt 0){throw 'Client profile incomplete'}
    if($Facts.Elevated -or $Facts.AdminGroup){throw 'Non-administrator account required'}
    if($Facts.UpAdapters -ne 0 -or $Facts.DefaultRoutes -ne 0){throw 'Isolated offline client required'}
}
function Get-ClientFacts {
    $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    if($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000){throw 'Windows 11 x64 client required'}
    $cpu=@(Get-CimInstance Win32_Processor -ErrorAction Stop)
    $arch='other'
    if($cpu.Count -gt 0 -and @($cpu|Where-Object {$_.Architecture -ne 9}).Count -eq 0){$arch='x64'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal=New-Object Security.Principal.WindowsPrincipal ($identity)
        $admin=@($identity.Groups|Where-Object {$_.Value -eq 'S-1-5-32-544'}).Count -ne 0
        $elevated=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
    $version=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction Stop
    $facts=[pscustomobject][ordered]@{
        ProductType=[int]$os.ProductType
        Build=[int]$os.BuildNumber
        Ubr=[int]$version.UBR
        Sku=[int]$os.OperatingSystemSKU
        Architecture=$arch
        Process64=[Environment]::Is64BitProcess
        Elevated=[bool]$elevated
        AdminGroup=[bool]$admin
        UpAdapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop|Where-Object {$_.Status -eq 'Up'}).Count
        DefaultRoutes=@(Get-NetRoute -ErrorAction Stop|Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')}).Count
    }
    Assert-ClientFacts $facts
    return $facts
}
function Read-ClientSmokeProof([string[]]$Lines,[int]$Build) {
    $id=Get-PreviewIdentity
    $pre=@($Lines|Where-Object {$_ -clike 'CLIENT_PRECHECK*'})
    $pass=@($Lines|Where-Object {$_ -clike 'P06_01_CLIENT_SMOKE_PASS*'})
    $hostProof=@($Lines|Where-Object {$_ -clike 'P06_01_PORTABLE_HOST_PASS*'})
    $expectedPre="CLIENT_PRECHECK build=$Build sha256=$($id.Sha256) x64=1 active_adapters=0 default_routes=0 elevated=0"
    $expectedPass="P06_01_CLIENT_SMOKE_PASS build=$Build bytes=$($id.Bytes) sha256=$($id.Sha256) single_file=1 startup_self_test=1 languages=2 worker_reviews=2 exit=0 sidecars=0 native_device_calls=0"
    if($pre.Count -ne 1 -or $pass.Count -ne 1 -or $hostProof.Count -ne 0 -or $pre[0] -cne $expectedPre -or $pass[0] -cne $expectedPass){throw 'Client smoke proof missing, duplicated or inconsistent'}
    if([array]::IndexOf($Lines,$pre[0]) -ge [array]::IndexOf($Lines,$pass[0])){throw 'Client smoke proof order'}
    return [pscustomobject][ordered]@{singleFile=1;startupSelfTest=1;languages=2;workerReviews=2;exitCode=0;sidecars=0;nativeDeviceCalls=0}
}

# Resolve relative receipt paths using PowerShell's current FileSystem
# location, not the process working directory. Never overwrite.
function Resolve-ObservationPath([string]$Path) {
    $leaf=Split-Path -Leaf $Path
    $parentPath=Split-Path -Parent $Path
    if(-not $parentPath){$parentPath='.'}
    if(-not $leaf -or [IO.Path]::GetExtension($leaf) -ine '.json' -or $leaf.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or $leaf.EndsWith(' ')){throw 'Receipt must be a regular JSON filename'}
    $parent=Get-Item -LiteralPath $parentPath -Force -ErrorAction Stop
    if($parent.PSProvider.Name -ne 'FileSystem' -or -not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Receipt directory is not regular'}
    $full=Join-Path $parent.FullName $leaf
    if(Test-Path -LiteralPath $full){throw 'Receipt already exists; will not overwrite'}
    return $full
}
function Write-ObservationNew([string]$Path,[byte[]]$Bytes) {
    if($Bytes.Length -lt 1 -or $Bytes.Length -gt 16384){throw 'Observation size outside bound'}
    $out=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$out.Write($Bytes,0,$Bytes.Length);$out.Flush($true)}finally{$out.Dispose()}
}
