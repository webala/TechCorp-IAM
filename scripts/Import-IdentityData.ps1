#Requires -Version 7.0
<#
.SYNOPSIS
    Load the TechCorp lab data for read-only identity reconciliation.
.PARAMETER AllowEmptyRoleGroups
    Accept an explicit [] as a known role with no expected groups.
.PARAMETER SourceText
    In-memory file contents captured by the security report. Apply the same validation.
.EXAMPLE
    $data = & ./scripts/Import-IdentityData.ps1
    $data.Employees.Count
    $data.Memberships.Count
    $data.RoleMappings['FinanceManager']
#>
[CmdletBinding()]
param([switch]$AllowEmptyRoleGroups, [hashtable]$SourceText)

$dataFolder = Join-Path (Split-Path -Parent $PSScriptRoot) 'data'

function Import-IdentityCsv {
    param([string]$FileName, [string[]]$RequiredColumns)

    $path = Join-Path $dataFolder $FileName
    try {
        if ($null -ne $SourceText) {
            $rows = @(ConvertFrom-Csv -InputObject $SourceText[$FileName] -ErrorAction Stop -WarningAction Stop)
        }
        else {
            $rows = @(Import-Csv -LiteralPath $path -Encoding utf8 -ErrorAction Stop -WarningAction Stop)
        }
    }
    catch {
        throw "Cannot import $FileName. Check the file and its CSV headers."
    }

    if ($rows.Count -eq 0) {
        throw "$FileName contains no records."
    }
    foreach ($row in $rows) {
        foreach ($column in $RequiredColumns) {
            if ([string]::IsNullOrWhiteSpace($row.PSObject.Properties[$column].Value)) {
                throw "$FileName has a missing or blank $column field."
            }
        }
    }
    return $rows
}

# Keep both collections as arrays even when the CSV contains only one record.
$employees = @(Import-IdentityCsv 'employees.csv' @('EmployeeId', 'DisplayName', 'Department', 'JobRole', 'Status'))
$memberships = @(Import-IdentityCsv 'memberships.csv' @('EmployeeId', 'GroupName'))

# One HR record per employee. Multiple group memberships are expected.
$seenIds = @{}
foreach ($employee in $employees) {
    $id = $employee.EmployeeId.Trim()
    if ($seenIds.ContainsKey($id)) {
        throw 'employees.csv contains a duplicate EmployeeId.'
    }
    $seenIds[$id] = $true
}

try {
    $json = if ($null -ne $SourceText) { $SourceText['role-mappings.json'] }
            else { Get-Content -LiteralPath (Join-Path $dataFolder 'role-mappings.json') -Raw -Encoding utf8 -ErrorAction Stop }
    $roleMappings = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -ErrorAction Stop
}
catch {
    throw 'Cannot import role-mappings.json. Check the file and its JSON syntax.'
}

if ($roleMappings -isnot [System.Collections.IDictionary] -or $roleMappings.psbase.Count -eq 0) {
    throw 'role-mappings.json must contain a non-empty object.'
}
foreach ($entry in $roleMappings.GetEnumerator()) {
    if ([string]::IsNullOrWhiteSpace($entry.Key) -or $entry.Value -isnot [array]) {
        throw 'Each role must have a name and an array of groups.'
    }
    if ($entry.Value.Count -eq 0 -and -not $AllowEmptyRoleGroups) {
        throw 'Each role must have at least one group.'
    }
    foreach ($group in $entry.Value) {
        if ($group -isnot [string] -or [string]::IsNullOrWhiteSpace($group)) {
            throw 'Each mapped group must be a non-empty string.'
        }
    }
}

# Preserve unknown roles and orphaned memberships for the reconciliation step.
[pscustomobject]@{
    Employees    = $employees
    Memberships  = $memberships
    RoleMappings = $roleMappings
}
