#Requires -Version 7.4
# Run with pwsh -NoProfile -File ./tests/Find-IdentityExceptions.Tests.ps1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Groups($Actual, [string[]]$Expected) {
    Assert-True ($Actual -is [array] -and $Actual.Count -eq $Expected.Count) 'Incorrect group array.'
    foreach ($group in $Expected) {
        Assert-True ($Actual -ccontains $group) 'Group missing or observed spelling changed.'
    }
}

# Run the full import and comparison chain against isolated synthetic inputs.
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts'
$root = Join-Path $PSScriptRoot ('fixture-' + [guid]::NewGuid().ToString('N'))
$scripts = Join-Path $root 'scripts'
$data = Join-Path $root 'data'
$find = Join-Path $scripts 'Find-IdentityExceptions.ps1'
$policy = Join-Path $data 'privileged-groups.json'
$null = New-Item -ItemType Directory -Path $root
try {
    $null = New-Item -ItemType Directory -Path $scripts, $data
    . "$PSScriptRoot/helpers/TestGroupCatalog.ps1"
    Set-Content -LiteralPath "$data/group-catalog.json" -Value (New-TestGroupCatalogJson)
    foreach ($name in 'Import-GroupCatalog.ps1','GroupPolicy.ps1','Import-IdentityData.ps1','Compare-IdentityAccess.ps1','Find-IdentityExceptions.ps1') {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination $scripts
    }
    @'
EmployeeId,DisplayName,Department,JobRole,Status
E1,One,Lab,Unknown,Terminated
E2,Two,Lab,Reader,Terminated
E3,Three,Lab,Reader,Terminated
E4,Four,Lab,Unknown,Active
E5,Five,Lab,Unknown,Unverified
E6,Six,Lab,Reader,Active
E7,Seven,Lab,Reader,Active
'@ | Set-Content -LiteralPath (Join-Path $data 'employees.csv')
    @'
EmployeeId,GroupName
E1,Read
E1,sg-it-admins
E1,SG-IT-Admins
E2,Read
E4,SG-IT-Admins
E5,Read
E6,Read
E7,SG-IT-Admins
E8,Read
E8,LabOwners
E9,Read
'@ | Set-Content -LiteralPath (Join-Path $data 'memberships.csv')
    Set-Content -LiteralPath (Join-Path $data 'role-mappings.json') -Value '{"Reader":["Read"]}'
    Set-Content -LiteralPath $policy -Value '["SG-IT-Admins","LabOwners"]'

    $before = Get-ChildItem -LiteralPath $data -File | Get-FileHash
    $rows = @(& $find)
    Assert-True ($rows.Count -eq 7) 'Expected seven exceptions and no ordinary reconciliation findings.'
    $expected = @{
        E1 = @('TERMINATED_WITH_ACCESS', 'Critical', 'Terminated')
        E2 = @('TERMINATED_WITH_ACCESS', 'High', 'Terminated')
        E3 = @('TERMINATED_NO_GROUP_ACCESS', 'Informational', 'Terminated')
        E4 = @('UNKNOWN_ROLE', 'Medium', 'Active')
        E5 = @('INVALID_STATUS', 'High', 'Unverified')
        E8 = @('ORPHANED_IDENTITY', 'Critical', $null)
        E9 = @('ORPHANED_IDENTITY', 'High', $null)
    }
    $byId = @{}
    foreach ($row in $rows) {
        $byId.Add($row.EmployeeId, $row)
        $rule = $expected[$row.EmployeeId]
        Assert-True ($row.Finding -ceq $rule[0] -and $row.Severity -ceq $rule[1]) 'Incorrect finding or severity.'
        Assert-True ($rule[2] -ceq $row.EmploymentStatus) 'Incorrect employment status.'
        Assert-True ($row.RequiresInvestigation -is [bool] -and
            $row.RequiresInvestigation -eq ($row.EmployeeId -ne 'E3')) 'Incorrect investigation flag.'
        Assert-True ($row.RemediationPerformed -is [bool] -and !$row.RemediationPerformed) 'Must be read-only.'
        Assert-True (![string]::IsNullOrWhiteSpace($row.RecommendedAction)) 'Missing recommendation.'
        Assert-True ($row.ActualGroups -is [array] -and $row.PrivilegedGroups -is [array]) 'Expected arrays.'
    }
    Assert-Groups $byId.E1.ActualGroups @('Read','sg-it-admins')
    Assert-Groups $byId.E1.PrivilegedGroups @('sg-it-admins')
    Assert-Groups $byId.E2.PrivilegedGroups @()
    Assert-Groups $byId.E3.ActualGroups @()
    Assert-Groups $byId.E4.PrivilegedGroups @('SG-IT-Admins')
    Assert-Groups $byId.E8.ActualGroups @('Read','LabOwners')
    Assert-Groups $byId.E8.PrivilegedGroups @('LabOwners')
    Assert-True ($byId.E8.RecommendedAction -match 'investigat') 'Orphans require investigation.'
    foreach ($file in $before) {
        Assert-True ((Get-FileHash -LiteralPath $file.Path).Hash -eq $file.Hash) 'An input file changed.'
    }

    # A bad policy must never silently downgrade a privileged exception.
    Remove-Item -LiteralPath $policy
    foreach ($invalid in $null, '[]', '"LabOwners"', '[false]', '[" "]', '["LabOwners",null]', '{bad') {
        if ($null -ne $invalid) { Set-Content -LiteralPath $policy -Value $invalid }
        $rejected = $false
        $received = @()
        try { & $find | ForEach-Object { $received += $_ } } catch { $rejected = $true }
        Assert-True ($rejected -and !$received.Count) 'Invalid policy must stop reporting before output.'
    }
    'All identity exception checks passed.'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
