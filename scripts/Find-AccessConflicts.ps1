#Requires -Version 7.4
using namespace System.Collections.Generic

<#
.SYNOPSIS
    Report one separation of duties violation per identity and conflicting rule.
.DESCRIPTION
    Validate data/sod-rules.json before evaluating actual group memberships.
    Include all HR and directory-only identities. No access changes are made.
.PARAMETER Snapshot
    Reuse a trusted in-process report snapshot instead of calling reconciliation.
.PARAMETER Completed
    Signal successful evaluation, including when there are no violations.
.EXAMPLE
    $conflicts = @(./scripts/Find-AccessConflicts.ps1)
    ConvertTo-Json -InputObject $conflicts -Depth 3
#>
[CmdletBinding()]
param([pscustomobject]$Snapshot, [ref]$Completed)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
if ($null -ne $Completed) { $Completed.Value = $false }
$comparer = [StringComparer]::OrdinalIgnoreCase

if ($null -ne $Snapshot) {
    $groupIndex = $Snapshot.GroupIndex
    $employees = $Snapshot.Employees
    $directoryOnly = $Snapshot.DirectoryOnly
}
else {
    $groupIndex = $directoryOnly = $null
    $compare = Join-Path $PSScriptRoot 'Compare-IdentityAccess.ps1'
    $employees = @(& $compare -DirectoryOnly ([ref]$directoryOnly) -GroupIndex ([ref]$groupIndex))
}

# Finish validating every rule before emitting any findings.
$json = if ($null -ne $Snapshot) { $Snapshot.ConflictPolicy }
        else { Read-StandalonePolicy 'sod-rules.json' }
$rules = @(Read-ConflictRules -Json $json)
Assert-PolicyReferences -Index $groupIndex -ConflictRules $rules

# Index both sides once. Each position identifies one validated rule in policy order.
$ruleIndex = [Dictionary[string, List[int]]]::new($comparer)
for ($position = 0; $position -lt $rules.Count; $position++) {
    foreach ($group in $rules[$position].Groups) {
        if (-not $ruleIndex.ContainsKey($group)) {
            $ruleIndex.Add($group, [List[int]]::new())
        }
        $ruleIndex[$group].Add($position)
    }
}

& { $employees; $directoryOnly } | ForEach-Object {
    $identity = $_
    if ($identity.ActualGroups.Count -lt 2) { return }

    # A group pair can reach the same rule twice. Evaluate each candidate only once.
    $candidates = [HashSet[int]]::new()
    foreach ($group in $identity.ActualGroups) {
        if ($ruleIndex.ContainsKey($group)) {
            $candidates.UnionWith($ruleIndex[$group])
        }
    }
    if ($candidates.Count -eq 0) { return }

    $actual = [HashSet[string]]::new([string[]]$identity.ActualGroups, $comparer)
    $violations = [List[int]]::new()
    foreach ($position in $candidates) {
        $rule = $rules[$position]
        if ($actual.Contains($rule.Groups[0]) -and $actual.Contains($rule.Groups[1])) {
            $violations.Add($position)
        }
    }

    # Restore policy order without sorting or scanning the entire rule list.
    $violations.Sort()
    foreach ($position in $violations) {
        $rule = $rules[$position]
        [pscustomobject]@{
            EmployeeId            = $identity.EmployeeId
            Finding               = 'SOD_VIOLATION'
            RuleId                = $rule.RuleId
            Severity              = $rule.Severity
            ConflictingGroups     = $rule.Groups.Clone()
            RequiresInvestigation = $true
            RemediationPerformed  = $false
        }
    }
}
if ($null -ne $Completed) { $Completed.Value = $true }
