#Requires -Version 7.4
using namespace System.Collections.Generic

<#
.SYNOPSIS
    Compare role entitlements with directory memberships, returning one object per HR employee.
.DESCRIPTION
    A null expected set means the employee was not evaluated. An empty array
    means the role explicitly grants no groups. UnknownObservedGroups identifies
    grants absent from the catalogue without filtering ActualGroups.
.PARAMETER DirectoryOnly
    Optional reference to receive directory-only identities.
.PARAMETER SourceText
    Source contents to import and validate instead of reading local files.
.PARAMETER Snapshot
    Trusted in-process projection of the report's validated identity inputs.
.PARAMETER SourceCounts
    Return validated row counts before membership deduplication.
.PARAMETER GroupIndex
    Receive the read-only name-to-status index used to validate role mappings.
.EXAMPLE
    $unmatched = $null
    $results = @(./scripts/Compare-IdentityAccess.ps1 -DirectoryOnly ([ref]$unmatched))
#>
[CmdletBinding(DefaultParameterSetName='Import')]
param(
    [ref]$DirectoryOnly,
    [Parameter(ParameterSetName='Import')][hashtable]$SourceText,
    [Parameter(ParameterSetName='Import')][ref]$SourceCounts,
    [Parameter(ParameterSetName='Import')][ref]$GroupIndex,
    [Parameter(ParameterSetName='Report', Mandatory, DontShow)]
    [PSTypeName('TechCorp.ReconciliationInput')][pscustomobject]$Snapshot
)

$ErrorActionPreference = 'Stop'
if ($null -ne $DirectoryOnly) { $DirectoryOnly.Value = $null }
if ($null -ne $GroupIndex) { $GroupIndex.Value = $null }
if ($PSCmdlet.ParameterSetName -eq 'Report') {
    $data = $Snapshot
    . (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
    Assert-PolicyReferences -Index $data.GroupIndex -RoleMappings $data.RoleMappings
}
else {
    $data = & (Join-Path $PSScriptRoot 'Import-IdentityData.ps1') -AllowEmptyRoleGroups -SourceText $SourceText
}
if ($null -ne $SourceCounts) {
    $SourceCounts.Value = @{ EmployeeCount = $data.Employees.Count; MembershipCount = $data.Memberships.Count }
}

# Use the same matching rules for IDs, roles and groups. Reject ambiguous roles.
$comparer = [StringComparer]::OrdinalIgnoreCase
$roles = [Dictionary[string, HashSet[string]]]::new($comparer)
foreach ($entry in $data.RoleMappings.GetEnumerator()) {
    $name = $entry.Key.Trim()
    if ($roles.ContainsKey($name)) {
        throw 'Multiple role mappings resolve to the same role name.'
    }
    $groups = [HashSet[string]]::new($comparer)
    foreach ($group in $entry.Value) {
        [void]$groups.Add($group.Trim())
    }
    $roles.Add($name, $groups)
}

# Record every grant before classifying it. The catalogue never filters directory evidence.
$memberships = [Dictionary[string, HashSet[string]]]::new($comparer)
$unknown = [Dictionary[string, List[string]]]::new($comparer)
foreach ($membership in $data.Memberships) {
    $id = $membership.EmployeeId.Trim()
    $name = $membership.GroupName.Trim()
    if (-not $memberships.ContainsKey($id)) {
        $memberships.Add($id, [HashSet[string]]::new($comparer))
    }
    if ($memberships[$id].Add($name) -and !$data.GroupIndex.ContainsKey($name)) {
        if (!$unknown.ContainsKey($id)) { $unknown.Add($id, [List[string]]::new()) }
        $unknown[$id].Add($name)
    }
}

foreach ($employee in $data.Employees) {
    $id = $employee.EmployeeId.Trim()
    $role = $employee.JobRole.Trim()
    $status = $employee.Status.Trim()
    $actual = [HashSet[string]]::new($comparer)
    # The importer guarantees unique HR IDs. Consume each ID once, even if skipped.
    if ($memberships.ContainsKey($id)) {
        $actual = $memberships[$id]
        [void]$memberships.Remove($id)
    }

    $result = [pscustomobject]@{
        EmployeeId       = $id
        JobRole          = $role
        EmploymentStatus = $status
        ExpectedGroups   = $null
        ActualGroups     = [string[]]$actual
        UnknownObservedGroups = $unknown.ContainsKey($id) ? $unknown[$id].ToArray() : [string[]]@()
        MissingGroups    = $null
        ExcessGroups     = $null
        MatchedGroups    = $null
        Findings         = @()
        IsCompliant      = $null
    }

    # Use ordinal comparisons so invisible extra characters cannot pass as Active.
    if ($comparer.Equals($status, 'Terminated')) {
        $result.Findings = @('PENDING_TERMINATION_REVIEW')
    }
    elseif (-not $comparer.Equals($status, 'Active')) {
        $result.Findings = @('INVALID_STATUS')
    }
    elseif (-not $roles.ContainsKey($role)) {
        $result.Findings = @('UNKNOWN_ROLE')
    }
    else {
        $expected = $roles[$role]
        # Set operations mutate their receiver. Work on copies to keep shared roles intact.
        $missing = [HashSet[string]]::new($expected, $comparer)
        $missing.ExceptWith($actual)        # E - A
        $excess = [HashSet[string]]::new($actual, $comparer)
        $excess.ExceptWith($expected)       # A - E
        $matched = [HashSet[string]]::new($expected, $comparer)
        $matched.IntersectWith($actual)     # E intersection A

        $result.ExpectedGroups = [string[]]$expected
        $result.MissingGroups = [string[]]$missing
        $result.ExcessGroups = [string[]]$excess
        $result.MatchedGroups = [string[]]$matched
        if ($missing.Count -gt 0) { $result.Findings += 'MISSING_ACCESS' }
        if ($excess.Count -gt 0) { $result.Findings += 'EXCESS_ACCESS' }
        $result.IsCompliant = $result.Findings.Count -eq 0
        if ($result.IsCompliant) { $result.Findings = @('COMPLIANT') }
    }
    $result
}

# Only IDs missing from HR remain. Keep them out of the employee result stream.
if ($null -ne $DirectoryOnly) {
    $DirectoryOnly.Value = @(
        foreach ($entry in $memberships.GetEnumerator()) {
            [pscustomobject]@{
                EmployeeId   = $entry.Key
                ActualGroups = [string[]]$entry.Value
                UnknownObservedGroups = $unknown.ContainsKey($entry.Key) ? $unknown[$entry.Key].ToArray() : [string[]]@()
            }
        }
    )
}
if ($null -ne $GroupIndex) { $GroupIndex.Value = $data.GroupIndex }
