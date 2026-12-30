#Requires -Version 7.4
using namespace System.Collections.Generic

<#
.SYNOPSIS
    Report offboarding, orphaned identity and HR data quality exceptions.
.DESCRIPTION
    Uses the reconciliation engine once. Privileged groups are defined in
    data/privileged-groups.json as a non-empty JSON array of group names.
    Orphaned means absent from this HR snapshot. No access changes are made.
.PARAMETER Snapshot
    Reuse a trusted in-process report snapshot instead of calling reconciliation.
.PARAMETER PrivilegedGroups
    Receive the validated policy set after successful completion.
.EXAMPLE
    $exceptions = @(./scripts/Find-IdentityExceptions.ps1)
    $exceptions | Group-Object Severity | Select-Object Name, Count
#>
[CmdletBinding()]
param([pscustomobject]$Snapshot, [ref]$PrivilegedGroups)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
if ($null -ne $PrivilegedGroups) { $PrivilegedGroups.Value = $null }

if ($null -ne $Snapshot) {
    $groupIndex = $Snapshot.GroupIndex
    $directoryOnly = $Snapshot.DirectoryOnly
    $reviews = $Snapshot.Employees | Where-Object { $null -eq $_.IsCompliant }
}
else {
    $groupIndex = $directoryOnly = $null
    $compare = Join-Path $PSScriptRoot 'Compare-IdentityAccess.ps1'
    $reviews = & $compare -DirectoryOnly ([ref]$directoryOnly) -GroupIndex ([ref]$groupIndex) |
        Where-Object { $null -eq $_.IsCompliant }
}

# Validate the policy before reporting so missing configuration cannot lower severity.
$json = if ($null -ne $Snapshot) { $Snapshot.PrivilegedPolicy }
        else { Read-StandalonePolicy 'privileged-groups.json' }
$privileged = Read-PrivilegedGroups -Json $json
Assert-PolicyReferences -Index $groupIndex -PrivilegedGroups $privileged

function New-IdentityException {
    param($Identity, [string]$Finding)

    # Retain the spelling observed in the directory, including for a single match.
    $matchesPolicy = [string[]]@(
        foreach ($group in $Identity.ActualGroups) {
            if ($privileged.Contains($group)) { $group }
        }
    )
    $status = $null
    if ($Finding -ne 'ORPHANED_IDENTITY') { $status = $Identity.EmploymentStatus }

    $investigate = $true
    switch ($Finding) {
        'PENDING_TERMINATION_REVIEW' {
            if ($Identity.ActualGroups.Count -eq 0) {
                $Finding = 'TERMINATED_NO_GROUP_ACCESS'
                $severity = 'Informational'
                $investigate = $false
                $action = 'Record that no group memberships were observed during offboarding.'
            }
            else {
                $Finding = 'TERMINATED_WITH_ACCESS'
                $severity = if ($matchesPolicy.Count -gt 0) { 'Critical' } else { 'High' }
                $action = 'Initiate urgent offboarding review'
            }
        }
        'ORPHANED_IDENTITY' {
            $severity = if ($matchesPolicy.Count -gt 0) { 'Critical' } else { 'High' }
            $action = 'Investigate account ownership and verify HR export completeness before any access decision.'
        }
        'UNKNOWN_ROLE' {
            $severity = 'Medium'
            $action = 'Confirm the job role and approved group mapping with HR and the access owner.'
        }
        'INVALID_STATUS' {
            $severity = 'High'
            $action = 'Verify employment status with HR before making an access decision.'
        }
        default { throw 'Unrecognised exception from the reconciliation engine.' }
    }

    [pscustomobject]@{
        EmployeeId            = $Identity.EmployeeId
        Finding               = $Finding
        Severity              = $severity
        EmploymentStatus      = $status
        # Keep the detector's evidence independent of the reconciliation array.
        ActualGroups          = $Identity.ActualGroups.Clone()
        PrivilegedGroups      = $matchesPolicy
        RequiresInvestigation = $investigate
        RecommendedAction     = $action
        RemediationPerformed  = $false
    }
}

foreach ($employee in $reviews) {
    foreach ($finding in $employee.Findings) {
        New-IdentityException -Identity $employee -Finding $finding
    }
}
foreach ($identity in $directoryOnly) {
    New-IdentityException -Identity $identity -Finding 'ORPHANED_IDENTITY'
}
if ($null -ne $PrivilegedGroups) { $PrivilegedGroups.Value = $privileged }
