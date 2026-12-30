#Requires -Version 7.4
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

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
$groupIndex = Get-PolicyGroupIndex -SourceText $SourceText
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

try {
    $json = if ($null -ne $SourceText) { $SourceText['role-mappings.json'] }
            else { Get-Content -LiteralPath (Join-Path $dataFolder 'role-mappings.json') -Raw -Encoding utf8 -ErrorAction Stop }
    $document = [System.Text.Json.JsonDocument]::Parse([string]$json, [System.Text.Json.JsonDocumentOptions]::new())
}
catch {
    throw 'Cannot import role-mappings.json. Check the file and its JSON syntax.'
}

# Enumerate every property before projecting to a dictionary. A normal JSON
# conversion can overwrite an earlier mapping with the same decoded name.
try {
    $roleMappings = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    if ($document.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
        throw 'role-mappings.json must contain a non-empty object.'
    }
    foreach ($entry in $document.RootElement.EnumerateObject()) {
        $name = $entry.Name.Trim()
        if (!$name -or $entry.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::Array) {
            throw 'Each role must have a name and an array of groups.'
        }
        if ($roleMappings.ContainsKey($name)) { throw 'Multiple role mappings resolve to the same role name.' }
        if ($entry.Value.GetArrayLength() -eq 0 -and !$AllowEmptyRoleGroups) {
            throw 'Each role must have at least one group.'
        }
        $roleMappings[$name] = [string[]]@(
            foreach ($group in $entry.Value.EnumerateArray()) {
                if ($group.ValueKind -ne [System.Text.Json.JsonValueKind]::String -or
                    [string]::IsNullOrWhiteSpace($group.GetString())) {
                    throw 'Each mapped group must be a non-empty string.'
                }
                $groupName = $group.GetString().Trim()
                Assert-PolicyGroup $groupIndex $groupName 'role-mappings.json'
                $groupName
            }
        )
    }
    if (!$roleMappings.psbase.Count) { throw 'role-mappings.json must contain a non-empty object.' }
}
finally { $document.Dispose() }

# Preserve unknown roles and orphaned memberships for the reconciliation step.
[pscustomobject]@{
    Employees    = $employees
    Memberships  = $memberships
    RoleMappings = $roleMappings
    GroupIndex   = $groupIndex
}
