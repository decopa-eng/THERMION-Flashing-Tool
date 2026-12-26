param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]{0,18}$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[1-9][0-9]{0,3}$'){throw 'Comparison run identity'}
# Download is scoped to this run. Select the latest receipt per slot;
# a partial rerun can retain a successful builder from an earlier attempt.
function Select-Records([string[]]$Names,[int]$Current){
    if($Names.Count -lt 2 -or $Names.Count -gt 100){throw 'Builder artifact count'}
    $latest=@{};$seen=@{}
    foreach($name in $Names){
        if(-not ($name -cmatch '^repro-record-([ab])-([1-9][0-9]{0,3})$')){throw 'Unexpected builder artifact name'}
        $slot=$Matches[1];$attempt=[int]$Matches[2]
        if($attempt -gt $Current -or $seen.ContainsKey($name)){throw 'Duplicate/future builder attempt'}
        $seen[$name]=$true
        if(-not $latest.ContainsKey($slot) -or $attempt -gt $latest[$slot].attempt){
            $latest[$slot]=[pscustomobject]@{name=$name;attempt=$attempt}
        }
    }
    if($latest.Count -ne 2){throw 'Both builder slots required'}
    return $latest
}
$current=[int]$env:GITHUB_RUN_ATTEMPT
$dirs=@(Get-ChildItem -LiteralPath $Directory -Force)
if(@($dirs|Where-Object {-not $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)}).Count -ne 0){throw 'Unexpected artifact root entry'}
$selected=Select-Records @($dirs|ForEach-Object {$_.Name}) $current
$records=@{}
foreach($dir in $dirs){
    if(-not ($dir.Name -cmatch '^repro-record-([ab])-([1-9][0-9]{0,3})$')){throw 'Artifact name'}
    $slot=$Matches[1];$attempt=[int]$Matches[2]
    $entries=@(Get-ChildItem -LiteralPath $dir.FullName -Force)
    if($entries.Count -ne 1 -or $entries[0].PSIsContainer -or ($entries[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entries[0].Name -cne "build-$slot.json" -or $entries[0].Length -gt 524288){throw 'Unexpected artifact contents'}
    $r=Get-Content -Raw -LiteralPath $entries[0].FullName|ConvertFrom-Json
    if($r.runId -isnot [string] -or $r.runId -cne $env:GITHUB_RUN_ID -or ($r.attempt -isnot [int] -and $r.attempt -isnot [long]) -or $r.attempt -ne $attempt -or $r.slot -cne $slot -or $r.commit -cne $env:GITHUB_SHA -or $r.smoke -cne 'PASS'){throw 'Builder receipt run/attempt/slot mismatch'}
    if($selected[$slot].name -ceq $dir.Name){$records[$slot]=$r}
}
$a=$records['a'];$b=$records['b']
Write-Output "REPRO_PAIR run=$env:GITHUB_RUN_ID current_attempt=$current a_attempt=$($a.attempt) b_attempt=$($b.attempt)"
$selectionDenials=0
$fixtures=@(
    ,@('repro-record-a-1')
    ,@('repro-record-a-1','repro-record-a-2')
    ,@('repro-record-a-1','repro-record-b-3')
    ,@('repro-record-a-1','repro-record-b-01')
    ,@('repro-record-a-1','repro-record-b-2','repro-record-b-2')
    ,@('repro-record-a-1','other-b-2')
)
foreach($fixture in $fixtures){
    $bad=$false
    try{[void](Select-Records $fixture 2)}catch{$bad=$true}
    if(-not $bad){throw 'Artifact selection denial survived'}
    ++$selectionDenials
}
$mixed=Select-Records @('repro-record-a-1','repro-record-b-1','repro-record-b-2') 2
if($mixed['a'].attempt -ne 1 -or $mixed['b'].attempt -ne 2){throw 'Mixed-attempt selection fixture'}
$both=Select-Records @('repro-record-a-2','repro-record-b-2') 2
if($both['a'].attempt -ne 2 -or $both['b'].attempt -ne 2){throw 'Same-attempt selection fixture'}
Write-Output "REPRO_SELECTION_PASS positive=2 denials=$selectionDenials"
function Assert-Pair($a,$b){
    foreach($r in @($a,$b)){
        if($r.schema -ne 1 -or $r.runId -cne $env:GITHUB_RUN_ID -or $r.attempt -lt 1 -or $r.attempt -gt $current -or $r.scope -cne 'P06-02_PREPARATION_ONLY' -or $r.commit -cne $env:GITHUB_SHA -or $r.smoke -cne 'PASS' -or $r.exe.sha256 -notmatch '^[a-f0-9]{64}$' -or $r.exe.bytes -le 0 -or $r.signed -or $r.embeddedFactoryData -or $r.physicalAccess -or $r.cleanClientVerified){throw 'Invalid scoped build record'}
    }
    if($a.slot -cne 'a' -or $b.slot -cne 'b'){throw 'Independent slot identities required'}
    foreach($key in @('sections','commit','tree','layoutSha256','runner','image','toolset','sdk','ucrt','configuration','tools','inputs','exe')){
        if(($a.$key|ConvertTo-Json -Compress -Depth 6) -cne ($b.$key|ConvertTo-Json -Compress -Depth 6)){throw "Reproducibility mismatch: $key"}
    }
}
Assert-Pair $a $b
$denied=0
foreach($field in @('commit','slot','image','smoke','physicalAccess','cleanClientVerified','exe','tools','inputs','layoutSha256','runId','attempt')){
    $mutant=($b|ConvertTo-Json -Depth 6|ConvertFrom-Json)
    switch($field){
      'commit' {$mutant.commit='0'*40}
      'runId' {$mutant.runId='0'}
      'attempt' {$mutant.attempt=$current+1}
      'slot' {$mutant.slot='a'}
      'image' {$mutant.image='wrong'}
      'smoke' {$mutant.smoke='FAIL'}
      'physicalAccess' {$mutant.physicalAccess=$true}
      'cleanClientVerified' {$mutant.cleanClientVerified=$true}
      'exe' {$mutant.exe.sha256='0'*64}
      'tools' {$mutant.tools[0].sha256='0'*64}
      'inputs' {$mutant.inputs[0].sha256='0'*64}
      'layoutSha256' {$mutant.layoutSha256='0'*64}
    }
    $rejected=$false
    try{Assert-Pair $a $mutant}catch{$rejected=$true}
    if(-not $rejected){throw "Mutation survived: $field"}; ++$denied
}
Write-Output "P06_02_REPRO_PREPARATION_PASS builds=2 bytes=$($a.exe.bytes) sha256=$($a.exe.sha256) inputs=$($a.inputs.Count) tools=$($a.tools.Count) denials=$denied actual_client_runs=0"
