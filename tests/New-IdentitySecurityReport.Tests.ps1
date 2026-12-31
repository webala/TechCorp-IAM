#Requires -Version 7.4
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
function Assert-True([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

$project = Split-Path -Parent $PSScriptRoot
$root = Join-Path $PSScriptRoot ('fixture-' + [guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$scripts = Join-Path $root 'scripts'
$reports = Join-Path $root 'reports'
$run = Join-Path $scripts 'New-IdentitySecurityReport.ps1'
$hr = Join-Path $data 'employees.csv'
$members = Join-Path $data 'memberships.csv'
$roles = Join-Path $data 'role-mappings.json'
$catalog = Join-Path $data 'group-catalog.json'
$sod = Join-Path $data 'sod-rules.json'
$requirements = Join-Path $data 'sod-requirements.json'
$privileged = Join-Path $data 'privileged-groups.json'
$baseline = Join-Path $data 'report-baseline.json'

function Set-TestBaseline([int]$Employees, [int]$Memberships) {
    $hashes = @{}
    foreach ($path in $roles,$privileged,$sod,$catalog,$requirements) {
        $hashes[(Split-Path -Leaf $path)] = (Get-FileHash -LiteralPath $path).Hash
    }
    @{EmployeeCount=$Employees; MembershipCount=$Memberships; PolicySha256=$hashes} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $baseline
}

function Assert-Blocked([string]$Label) {
    $before = @(Get-ChildItem -LiteralPath $reports -Force).Count
    $received = @()
    $failed = $false
    try { & $run -ExportFormat Both | ForEach-Object { $received += $_ } }
    catch { $failed = $true }
    Assert-True ($failed -and !$received.Count -and @(Get-ChildItem -LiteralPath $reports -Force).Count -eq $before) "Unsafe failure for $Label."
}

$null = New-Item -ItemType Directory -Path $root
try {
    $null = New-Item -ItemType Directory -Path $data,$scripts,$reports
    . "$PSScriptRoot/helpers/TestGroupCatalog.ps1"
    Set-Content -LiteralPath $catalog -Value (New-TestGroupCatalogJson)
    Set-Content -LiteralPath $requirements -Value (New-TestSoDRequirementsJson -Scope 8,9,10,11,12,16 -Prohibited @{
        '11,12'='Critical'; '8,11'='Low'; '8,16'='High'
    })
    foreach ($name in 'SoDRequirements','Test-SoDPolicyCompleteness','Import-GroupCatalog','GroupPolicy','Import-IdentityData','Compare-IdentityAccess','Find-IdentityExceptions','Find-AccessConflicts','New-IdentitySecurityReport','Export-IdentityReport') {
        $src = Join-Path $project "scripts/$name.ps1"
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $scripts }
    }
    $compare = Join-Path $scripts 'Compare-IdentityAccess.ps1'
    $detect = Join-Path $scripts 'Find-AccessConflicts.ps1'
    $exceptions = Join-Path $scripts 'Find-IdentityExceptions.ps1'
    $counter = Join-Path $root 'calls.txt'
    Add-Content -LiteralPath $compare -Value 'Add-Content -LiteralPath (Join-Path $PSScriptRoot "../calls.txt") -Value "once"'
    @'
EmployeeId,DisplayName,Department,JobRole,Status
E1,One,Lab,Worker,Active
E2,Two,Lab,Reader,Active
E3,Three,Lab,Unknown,Active
E4,Four,Lab,Worker,Terminated
E5,Five,Lab,Worker,Terminated
E6,Six,Lab,Worker,Other
=Test,Seven,Lab,Reader,Active
'@ | Set-Content -LiteralPath $hr
    @'
EmployeeId,GroupName
E1,Admin
E1,Pay
E1,Read
E1,ADMIN
E2,Read
E5,Admin
E8,Pay
=Test,Read
=Test,+Risk
'@ | Set-Content -LiteralPath $members
    Set-Content -LiteralPath $roles -Value '{"Reader":["Read"],"Worker":["Read","Write","Buy"]}'
    Set-Content -LiteralPath $privileged -Value '["Admin"]'
    @'
[
 {"RuleId":"SOD-001","Name":"A","Description":"One","Severity":"Critical","ConflictingGroups":["Admin","Pay"]},
 {"RuleId":"SOD-002","Name":"B","Description":"Two","Severity":"Low","ConflictingGroups":["Read","Pay"]},
 {"RuleId":"@Rule","Name":"C","Description":"Three","Severity":"High","ConflictingGroups":["+Risk","Read"]}
]
'@ | Set-Content -LiteralPath $sod
    Set-TestBaseline 7 9
    $r = & $run
    Assert-True ($null -ne $r.Summary) 'Missing report summary.'
    Assert-True (@(Get-Content -LiteralPath $counter).Count -eq 1) 'Expected one reconciliation per run.'
    Assert-True (@(Get-ChildItem -LiteralPath $reports).Count -eq 0) 'Unexpected default export.'
    $summary = $r.Summary
    $metrics = @{TotalIdentities=8; TotalEmployees=7; DirectoryOnlyIdentities=1; EvaluatedEmployees=3
        UnevaluatedEmployees=4; CompliantEmployees=1; NonCompliantEmployees=2; ComplianceRate=33.33
        TotalFindings=11; AffectedIdentities=7; InvestigationRequired=10; CriticalIdentities=2}
    foreach ($name in $metrics.Keys) { Assert-True ($summary.$name -eq $metrics[$name]) "Wrong metric $name." }
    Assert-True ($summary.FindingsBySeverity.Critical -eq 3 -and $summary.FindingsBySeverity.Low -eq 1) 'Incorrect finding totals.'
    Assert-True ($summary.IdentitiesByHighestSeverity.Critical -eq 2 -and $summary.IdentitiesByHighestSeverity.Low -eq 0) 'Incorrect highest risk.'
    Assert-True ($summary.FindingsByCategory.AccessDrift -eq 3 -and $summary.FindingsByCategory.IdentityException -eq 5 -and
        $summary.FindingsByCategory.SeparationOfDuties -eq 3) 'Incorrect category counts.'
    Assert-True ($r.Metadata.ControlsExecuted.Count -eq 3 -and $r.Metadata.ExecutionStatus -eq 'Success') 'Missing control status.'
    $e1 = @($r.Findings | Where-Object EmployeeId -eq E1)
    Assert-True ($e1.Count -eq 4 -and ($r.IdentityRisk | Where-Object EmployeeId -eq E1).FindingCount -eq 4) 'Expected four distinct E1 findings.'
    Assert-True ($e1.FindingId -ccontains 'E1-SOD_VIOLATION-SOD-001') 'Incorrect stable rule ID.'
    $extra = $e1 | Where-Object Finding -eq EXCESS_ACCESS
    $missing = $e1 | Where-Object Finding -eq MISSING_ACCESS
    Assert-True ($extra.AffectedGroups.Count -eq 2 -and $extra.Severity -eq 'Critical' -and $missing.AffectedGroups.Count -eq 2 -and $missing.Severity -eq 'Medium') 'Drift aggregation failed.'
    Assert-True ($r.Findings.Finding -notcontains 'PENDING_TERMINATION_REVIEW' -and $r.Findings.EmployeeId -notcontains 'E2') 'Unexpected drift or intermediate finding.'
    foreach ($item in $r.Findings) {
        Assert-True ($item.AffectedGroups -is [string[]] -and !$item.RemediationPerformed -and $item.RecommendedAction) 'Invalid normalised evidence.'
    }
    $info = $r.Findings | Where-Object EmployeeId -eq E4
    Assert-True (!$info.RequiresInvestigation -and $info.Severity -eq 'Informational' -and !$info.AffectedGroups.Count) 'Informational termination changed.'
    $export = & $run -ExportFormat Both
    $dir = Join-Path $reports $export.Metadata.RunId
    $jsonPath = Join-Path $dir 'report.json'
    $csvPath = Join-Path $dir 'findings.csv'
    $round = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
    $csv = @(Import-Csv -LiteralPath $csvPath)
    Assert-True ($round.Metadata.RunId -ne $r.Metadata.RunId -and $round.Summary.TotalFindings -eq 11 -and $csv.Count -eq 11) 'Run ID or round trip failed.'
    Assert-True ($round.Findings.Count -eq 11 -and $round.Summary.ComplianceRate -is [double] -and $round.Metadata.DurationMs -is [long]) 'JSON types changed.'
    Assert-True (($csv[0].PSObject.Properties.Name -join ',') -ceq 'RunId,FindingId,EmployeeId,Category,Finding,Severity,RuleId,AffectedGroups,RequiresInvestigation,RecommendedAction,RemediationPerformed') 'CSV schema mismatch.'
    $formula = $csv | Where-Object Finding -eq SOD_VIOLATION | Where-Object RuleId -like '*Rule'
    Assert-True ($formula.EmployeeId -ceq "'=Test" -and $formula.RuleId -ceq "'@Rule" -and $formula.AffectedGroups -ceq "'+Risk | Read") 'Unsafe formula-like CSV cells.'
    $raw = $round.Findings | Where-Object RuleId -eq '@Rule'
    Assert-True ($raw.EmployeeId -ceq '=Test' -and $raw.AffectedGroups[0] -ceq '+Risk' -and $raw.RequiresInvestigation -is [bool]) 'JSON evidence changed.'
    $empty = $round.Findings | Where-Object EmployeeId -eq E4
    Assert-True ($empty.AffectedGroups -is [array] -and !$empty.AffectedGroups.Count -and $null -eq $empty.RuleId) 'Empty array or null changed.'
    foreach ($path in $csvPath,$jsonPath) {
        $hash = (Get-FileHash -LiteralPath $path).Hash
        Assert-True ((Get-Content -LiteralPath (Join-Path $dir 'SHA256SUMS.txt') -Raw).Contains($hash)) 'Bad export checksum.'
        if (!$IsWindows) { Assert-True (([int][IO.File]::GetUnixFileMode($path) -band 63) -eq 0) 'Export readable by other users.' }
    }
    $oldHash = (Get-FileHash -LiteralPath $csvPath).Hash
    # Retry the exact same run ID to exercise the no-overwrite guard.
    . (Join-Path $scripts 'Export-IdentityReport.ps1')
    $refused = $false
    try { Export-IdentityReport -Report $export -Format Both } catch { $refused = $true }
    Assert-True ($refused -and (Get-FileHash -LiteralPath $csvPath).Hash -eq $oldHash) 'Duplicate run overwrote history.'
    Assert-True (@(Get-ChildItem -LiteralPath $reports -Force -Filter '.pending-*').Count -eq 0) 'Export staging left behind.'
    $goodBaseline = Get-Content -LiteralPath $baseline -Raw
    Set-Content -LiteralPath $baseline -Value ('{"EmployeeCount":150000,' + $goodBaseline.TrimStart().Substring(1))
    Assert-Blocked 'ambiguous baseline'
    Set-Content -LiteralPath $baseline -Value $goodBaseline
    (Get-Content -LiteralPath $hr -Raw).Replace('E1,','e1,') | Set-Content -LiteralPath $hr
    (Get-Content -LiteralPath $sod -Raw).Replace('SOD-001','sod-001') | Set-Content -LiteralPath $sod
    Assert-Blocked 'policy changed'
    Set-TestBaseline 7 9
    $next = & $run -ExportFormat Csv
    Assert-True (!(Compare-Object $r.Findings.FindingId $next.Findings.FindingId -CaseSensitive)) 'Identifiers changed across case or time.'
    Assert-True ((Get-FileHash -LiteralPath $csvPath).Hash -eq $oldHash) 'Historical export overwritten.'
    Assert-True (!(Test-Path -LiteralPath (Join-Path $reports "$($next.Metadata.RunId)/report.json"))) 'Unexpected JSON export.'
    Set-TestBaseline 8 9
    Assert-Blocked 'incomplete HR'
    Set-TestBaseline 7 10
    Assert-Blocked 'incomplete directory'
    Set-TestBaseline 7 9
    $original = Get-Content -LiteralPath $detect -Raw
    Add-Content -LiteralPath $detect -Value @'
[pscustomobject]@{
    EmployeeId='E1'; RuleId='sod-001'; Finding='SOD_VIOLATION'; Severity='Critical'
    ConflictingGroups=@('Admin','Pay'); RequiresInvestigation=$true; RemediationPerformed=$false
}
'@
    Assert-Blocked 'duplicate SoD condition'
    Set-Content -LiteralPath $detect -Value $original
    Add-Content -LiteralPath $detect -Value 'throw "test failure"'
    Assert-Blocked 'component error'
    Set-Content -LiteralPath $detect -Value ''
    Assert-Blocked 'silent detector failure'
    Set-Content -LiteralPath $detect -Value $original
    Add-Content -LiteralPath $detect -Value 'Add-Content -LiteralPath (Join-Path $PSScriptRoot "../data/employees.csv") -Value ""'
    Assert-Blocked 'input changed mid-run'
    Set-Content -LiteralPath $detect -Value $original
    $saved = Get-Content -LiteralPath $exceptions -Raw
    Add-Content -LiteralPath $exceptions -Value 'New-IdentityException -Identity $directoryOnly[0] -Finding "ORPHANED_IDENTITY"'
    Assert-Blocked 'duplicate finding'
    Set-Content -LiteralPath $exceptions -Value $saved
    Set-Content -LiteralPath $hr -Value "EmployeeId,DisplayName,Department,JobRole,Status`nE2,Two,Lab,Reader,Active"
    Set-Content -LiteralPath $members -Value "EmployeeId,GroupName`nE2,Read"
    Set-TestBaseline 1 1
    $clean = & $run -ExportFormat Both
    $cleanDir = Join-Path $reports $clean.Metadata.RunId
    Assert-True ($clean.Summary.ComplianceRate -eq 100 -and $clean.Findings -is [array] -and !$clean.Findings.Count) 'Expected empty report.'
    Assert-True (@(Get-Content -LiteralPath (Join-Path $cleanDir 'findings.csv')).Count -eq 1) 'Missing empty CSV header.'
    Set-Content -LiteralPath $hr -Value "EmployeeId,DisplayName,Department,JobRole,Status`nE2,Two,Lab,Reader,Invalid"
    $unresolved = & $run -ExportFormat Json
    Assert-True ($null -eq $unresolved.Summary.ComplianceRate -and $unresolved.Findings.Count -eq 1) 'Undefined compliance must be null.'
    Assert-True (!(Test-Path -LiteralPath (Join-Path $reports "$($unresolved.Metadata.RunId)/findings.csv"))) 'Unexpected CSV export.'
    # Different employee and rule boundaries would collide if simply joined with hyphens.
    @'
EmployeeId,DisplayName,Department,JobRole,Status
A,One,Lab,Reader,Active
A-SOD_VIOLATION-B,Two,Lab,Reader,Active
'@ | Set-Content -LiteralPath $hr
    @'
EmployeeId,GroupName
A,Admin
A,Pay
A-SOD_VIOLATION-B,Read
A-SOD_VIOLATION-B,Pay
'@ | Set-Content -LiteralPath $members
    (Get-Content -LiteralPath $sod -Raw).Replace('sod-001','B-SOD_VIOLATION-C').Replace('SOD-002','C') | Set-Content -LiteralPath $sod
    Set-TestBaseline 2 4
    $twoIds = @((& $run).Findings | Where-Object Category -eq SeparationOfDuties)
    Assert-True ($twoIds.Count -eq 2 -and $twoIds[0].FindingId -cne $twoIds[1].FindingId) 'Ambiguous finding ID boundary.'
    # Approved privileged access must not inflate ordinary excess access.
    # A compliant role can still contain a prohibited pair.
    Set-Content -LiteralPath $roles -Value '{"Reader":["Read","Pay"],"Owner":["Admin"]}'
    Set-Content -LiteralPath $hr -Value "EmployeeId,DisplayName,Department,JobRole,Status`nA,One,Lab,Owner,Active`nA-SOD_VIOLATION-B,Two,Lab,Reader,Active"
    Set-TestBaseline 2 4
    $mixed = & $run
    $ordinary = @($mixed.Findings | Where-Object Category -eq AccessDrift)
    Assert-True ($ordinary.Count -eq 1 -and $ordinary[0].Severity -eq 'High' -and
        $ordinary[0].AffectedGroups.Count -eq 1 -and $ordinary[0].AffectedGroups[0] -eq 'Pay') 'Privilege must apply to excess groups only.'
    Assert-True ($mixed.Summary.CompliantEmployees -eq 1 -and $mixed.Summary.FindingsByCategory.SeparationOfDuties -eq 2) 'Compliance suppressed a conflict.'
    Add-Content -LiteralPath $privileged -Value ' '
    Assert-Blocked 'privileged policy changed'
    Set-TestBaseline 2 4
    Add-Content -LiteralPath $roles -Value ' '
    Assert-Blocked 'role policy changed'
    Set-TestBaseline 2 4
    Remove-Item -LiteralPath $baseline
    Assert-Blocked 'missing baseline'
    'All identity security report checks passed.'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
