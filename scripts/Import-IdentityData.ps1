#Requires -Version 7.4
<#
.SYNOPSIS
    Load the TechCorp lab data for read-only identity reconciliation.
.PARAMETER AllowEmptyRoleGroups
    Accept an explicit [] as a known role with no expected groups.
.PARAMETER SourceText
    In-memory file contents captured by the security report. Apply the same validation.
.PARAMETER ReportCounts
    Report mode. Check the captured CSV totals and validate all three captured policies.
    Without this parameter, only role mappings are required for standalone reconciliation.
.EXAMPLE
    $data = & ./scripts/Import-IdentityData.ps1
    $data.Employees.Count
    $data.Memberships.Count
    $data.RoleMappings['FinanceManager']
#>
[CmdletBinding()]
param(
    [switch]$AllowEmptyRoleGroups,
    [hashtable]$SourceText,
    [ValidateNotNull()][hashtable]$ReportCounts
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
$forReport = $PSBoundParameters.ContainsKey('ReportCounts')
if ($forReport -and $null -eq $SourceText) { throw 'Report validation requires captured inputs.' }
$dataFolder = Join-Path (Split-Path -Parent $PSScriptRoot) 'data'

function Import-IdentityCsv {
    param([string]$FileName, [string[]]$RequiredColumns)

    # Parse logical CSV records once. Converting to objects first can silently
    # discard extra fields, and a line or comma split would break quoted data.
    try {
        $text = if ($null -ne $SourceText) { $SourceText[$FileName] }
                else { [IO.File]::ReadAllText((Join-Path $dataFolder $FileName), [Text.UTF8Encoding]::new($false, $true)) }
        $reader = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new([IO.StringReader]::new($text))
        $reader.SetDelimiters(',')
        $reader.HasFieldsEnclosedInQuotes = $true
        $reader.TrimWhiteSpace = $false
    }
    catch { throw "Cannot import $FileName. Check the CSV file." }

    try {
        $columns = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::OrdinalIgnoreCase)
        $header = $reader.ReadFields()
        if ($null -eq $header) { throw "$FileName contains no records." }
        for ($i = 0; $i -lt $header.Length; $i++) {
            if (!$columns.TryAdd($header[$i], $i)) { throw "$FileName has duplicate CSV headers." }
        }
        foreach ($column in $RequiredColumns) {
            if (!$columns.ContainsKey($column)) { throw "$FileName is missing the $column column." }
        }
        if ($header.Length -ne $RequiredColumns.Length) { throw "$FileName has unexpected CSV columns." }

        $count = 0
        while (!$reader.EndOfData) {
            $values = $reader.ReadFields()
            if ($values.Length -ne $header.Length) { throw "$FileName has a record with an invalid field count." }
            $row = [ordered]@{}
            foreach ($column in $RequiredColumns) {
                $value = $values[$columns[$column]]
                if ([string]::IsNullOrWhiteSpace($value)) { throw "$FileName has a missing or blank $column field." }
                $row[$column] = $value
            }
            $count++
            [pscustomobject]$row
        }
        if (!$count) { throw "$FileName contains no records." }
    }
    catch [Microsoft.VisualBasic.FileIO.MalformedLineException] {
        throw "$FileName contains a malformed CSV record."
    }
    finally { $reader.Dispose() }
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

if ($forReport -and ($employees.Count -ne $ReportCounts.EmployeeCount -or
    $memberships.Count -ne $ReportCounts.MembershipCount)) {
    throw 'Source row counts differ from the baseline.'
}

$catalogue = $null
$groupIndex = Get-PolicyGroupIndex -SourceText $SourceText -Catalogue ([ref]$catalogue)
$json = if ($null -ne $SourceText) { $SourceText['role-mappings.json'] }
        else { Read-StandalonePolicy 'role-mappings.json' }

$roleMappings = Read-RoleMappings -Json $json -AllowEmptyRoleGroups:$AllowEmptyRoleGroups
$references = @{ RoleMappings = $roleMappings }
if ($forReport) {
    $references.PrivilegedGroups = Read-PrivilegedGroups -Json $SourceText['privileged-groups.json']
    $references.ConflictRules = @(Read-ConflictRules -Json $SourceText['sod-rules.json'])
}
Assert-PolicyReferences -Index $groupIndex @references

# Preserve unknown roles and orphaned memberships for the reconciliation step.
$result = [ordered]@{
    Employees    = $employees
    Memberships  = $memberships
    RoleMappings = $roleMappings
    GroupIndex   = $groupIndex
}
if ($forReport) {
    . (Join-Path $PSScriptRoot 'SoDRequirements.ps1')
    $result.CoverageInput = New-SoDCoverageInput -Json $SourceText['sod-requirements.json'] `
        -Catalogue $catalogue -RoleMappings $roleMappings -Rules $references.ConflictRules
    $result.PrivilegedGroups = $references.PrivilegedGroups
    $result.ConflictRules = $references.ConflictRules
}
[pscustomobject]$result
