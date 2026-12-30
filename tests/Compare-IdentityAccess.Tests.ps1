#Requires -Version 7.4
# Run with pwsh -NoProfile -File ./tests/Compare-IdentityAccess.Tests.ps1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-Set($Actual, [string[]]$Expected, [string]$Label) {
    Assert-True ($Actual -is [array]) "$Label must be an array."
    Assert-True ($Actual.Count -eq $Expected.Count) "$Label has an incorrect count."
    foreach ($item in $Expected) {
        Assert-True ($Actual -contains $item) "$Label is missing an expected value."
    }
}

# Copy the scripts so the real importer reads only these synthetic fixtures.
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts'
$root = Join-Path $PSScriptRoot ('fixture-' + [guid]::NewGuid().ToString('N'))
$scripts = Join-Path $root 'scripts'
$data = Join-Path $root 'data'
$compare = Join-Path $scripts 'Compare-IdentityAccess.ps1'
$import = Join-Path $scripts 'Import-IdentityData.ps1'
$mappingFile = Join-Path $data 'role-mappings.json'

$null = New-Item -ItemType Directory -Path $root
try {
    $null = New-Item -ItemType Directory -Path $scripts, $data
    Copy-Item -LiteralPath (Join-Path $source 'Compare-IdentityAccess.ps1') -Destination $compare
    Copy-Item -LiteralPath (Join-Path $source 'Import-IdentityData.ps1') -Destination $import
    foreach ($name in 'Import-GroupCatalog.ps1','GroupPolicy.ps1') {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination $scripts
    }
    . "$PSScriptRoot/helpers/TestGroupCatalog.ps1"
    Set-Content -LiteralPath "$data/group-catalog.json" -Value (New-TestGroupCatalogJson)
    @'
EmployeeId,DisplayName,Department,JobRole,Status
E1,Test One,Lab,Reader,Active
E2,Test Two,Lab,Writer,Active
E3,Test Three,Lab,Reader,Active
E4,Test Four,Lab,Unknown,Active
E5,Test Five,Lab,Unknown,Terminated
E6,Test Six,Lab,Reader,Unexpected
E7,Test Seven,Lab,Reader,Active
'@ | Set-Content -LiteralPath (Join-Path $data 'employees.csv')
    @'
EmployeeId,GroupName
E1,Read
e1,READ
E2,Read
E2,Admin
E4,Admin
E5,Read
E7,Read
E7,Admin
E9,Admin
E9,Read
'@ | Set-Content -LiteralPath (Join-Path $data 'memberships.csv')
    $roles = '{"Reader":["Read"],"Writer":["Read","Write","Write"]}'
    Set-Content -LiteralPath $mappingFile -Value $roles

    $directoryOnly = $null
    $rows = @(& $compare -DirectoryOnly ([ref]$directoryOnly))
    Assert-True ($rows.Count -eq 7) 'Expected one result per HR employee.'
    $byId = @{}
    foreach ($row in $rows) {
        foreach ($name in 'EmployeeId', 'JobRole', 'EmploymentStatus') {
            Assert-True ($row.$name -is [string]) "$name must be a string."
        }
        $byId.Add($row.EmployeeId, $row)
    }
    Assert-Set $byId.E1.Findings @('COMPLIANT') 'Exact match'
    Assert-Set $byId.E1.ActualGroups @('Read') 'Duplicate memberships'
    Assert-True ($byId.E1.IsCompliant -is [bool] -and $byId.E1.IsCompliant) 'Expected true compliance.'
    Assert-Set $byId.E2.ExpectedGroups @('Read','Write') 'Expected groups'
    Assert-Set $byId.E2.ActualGroups @('Read','Admin') 'Actual groups'
    Assert-Set $byId.E2.MissingGroups @('Write') 'Expected minus actual'
    Assert-Set $byId.E2.ExcessGroups @('Admin') 'Actual minus expected'
    Assert-Set $byId.E2.MatchedGroups @('Read') 'Intersection'
    Assert-Set $byId.E2.Findings @('MISSING_ACCESS','EXCESS_ACCESS') 'Simultaneous findings'
    Assert-True ($byId.E2.IsCompliant -is [bool] -and !$byId.E2.IsCompliant) 'Expected false compliance.'
    Assert-Set $byId.E3.ActualGroups @() 'No memberships'
    Assert-Set $byId.E3.MissingGroups @('Read') 'All access missing'
    Assert-Set $byId.E3.Findings @('MISSING_ACCESS') 'Missing only'
    Assert-Set $byId.E7.Findings @('EXCESS_ACCESS') 'Excess only'

    $skipped = @{ E4 = 'UNKNOWN_ROLE'; E5 = 'PENDING_TERMINATION_REVIEW'; E6 = 'INVALID_STATUS' }
    foreach ($id in $skipped.Keys) {
        Assert-Set $byId[$id].Findings @($skipped[$id]) 'Skipped finding'
        foreach ($field in 'ExpectedGroups','MissingGroups','ExcessGroups','MatchedGroups','IsCompliant') {
            Assert-True ($null -eq $byId[$id].$field) "Skipped $field must be null."
        }
    }
    Assert-Set $byId.E4.ActualGroups @('Admin') 'Unknown role retains evidence'
    Assert-Set $byId.E5.ActualGroups @('Read') 'Terminated retains evidence'
    Assert-True ($directoryOnly -is [array] -and $directoryOnly.Count -eq 1 -and
        $directoryOnly[0].EmployeeId -eq 'E9') 'Incorrect directory-only identities.'
    Assert-Set $directoryOnly[0].ActualGroups @('Admin','Read') 'Directory-only evidence'

    Set-Content -LiteralPath $mappingFile -Value '{"Reader":[],"Writer":["Write"]}'
    $rejected = $false
    try { $null = & $import } catch { $rejected = $true }
    Assert-True $rejected 'Default import must still reject empty mappings.'
    $empty = @(& $compare)
    $withAccess = $empty | Where-Object EmployeeId -eq E1
    $withoutAccess = $empty | Where-Object EmployeeId -eq E3
    Assert-Set $withAccess.ExpectedGroups @() 'Known empty expectation'
    Assert-Set $withAccess.ExcessGroups @('Read') 'Unexpected access for an empty role'
    Assert-Set $withoutAccess.Findings @('COMPLIANT') 'Two empty sets'
    Assert-Set $withoutAccess.MatchedGroups @() 'Empty intersection'

    # A soft hyphen is invisible in many displays but is not part of the status.
    Add-Content -LiteralPath (Join-Path $data 'employees.csv') -Value "E8,Test Eight,Lab,Reader,Act`u{00AD}ive"
    $unexpected = & $compare | Where-Object EmployeeId -eq E8
    Assert-Set $unexpected.Findings @('INVALID_STATUS') 'Unrecognised status with a soft hyphen'
    Assert-True ($null -eq $unexpected.IsCompliant) 'Invalid status must skip comparison.'

    foreach ($invalid in '{"Reader":"Read"}', '{"Reader":[" "]}', '{"Reader":["Read"]," reader ":["Write"]}') {
        Set-Content -LiteralPath $mappingFile -Value $invalid
        $rejected = $false
        $received = @()
        try { & $compare | ForEach-Object { $received += $_ } } catch { $rejected = $true }
        Assert-True ($rejected -and $received.Count -eq 0) 'Invalid mappings must fail before output.'
    }
    'All identity comparison checks passed.'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
