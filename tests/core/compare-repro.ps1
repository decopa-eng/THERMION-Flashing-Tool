param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$files=@(Get-ChildItem -LiteralPath $Directory -Recurse -File)
if($files.Count -ne 2){throw 'Expected exactly two builder records'}
$a=Get-Content -Raw -LiteralPath ($files|Where-Object Name -eq 'build-a.json').FullName|ConvertFrom-Json
$b=Get-Content -Raw -LiteralPath ($files|Where-Object Name -eq 'build-b.json').FullName|ConvertFrom-Json
function Assert-Pair($a,$b){
    foreach($r in @($a,$b)){
        if($r.schema -ne 1 -or $r.scope -cne 'P06-02_PREPARATION_ONLY' -or $r.commit -cne $env:GITHUB_SHA -or $r.smoke -cne 'PASS' -or $r.exe.sha256 -notmatch '^[a-f0-9]{64}$' -or $r.exe.bytes -le 0 -or $r.signed -or $r.embeddedFactoryData -or $r.physicalAccess -or $r.cleanClientVerified){throw 'Invalid scoped build record'}
    }
    if($a.slot -cne 'a' -or $b.slot -cne 'b'){throw 'Independent slot identities required'}
    foreach($key in @('sections','commit','tree','layoutSha256','runner','image','toolset','sdk','ucrt','configuration','tools','inputs','exe')){
        if(($a.$key|ConvertTo-Json -Compress -Depth 6) -cne ($b.$key|ConvertTo-Json -Compress -Depth 6)){throw "Reproducibility mismatch: $key"}
    }
}
Assert-Pair $a $b
$denied=0
foreach($field in @('commit','slot','image','smoke','physicalAccess','cleanClientVerified','exe','tools','inputs','layoutSha256')){
    $mutant=($b|ConvertTo-Json -Depth 6|ConvertFrom-Json)
    switch($field){
      'commit' {$mutant.commit='0'*40}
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
