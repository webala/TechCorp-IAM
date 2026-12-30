#Requires -Version 7.4
using namespace System.Collections.Generic
using namespace System.Text.Json

<#
.SYNOPSIS
    Validate a group catalogue and index active and retired records.
.PARAMETER Path
    Trusted catalogue file. Defaults to the project's data/group-catalog.json.
.PARAMETER Json
    Captured catalogue text. Never fall back to disk when supplied.
.EXAMPLE
    $catalog = & ./scripts/Import-GroupCatalog.ps1
    $catalog.ById['grp-005'].Owner
    $catalog.ByName['SG-Legacy-Finance'].Status
#>
[CmdletBinding(DefaultParameterSetName='File')]
param(
    [Parameter(ParameterSetName='File')]
    [string]$Path = (Join-Path $PSScriptRoot '../data/group-catalog.json'),
    [Parameter(ParameterSetName='Text', Mandatory)]
    [AllowEmptyString()][string]$Json
)

$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -eq 'File') {
    try {
        $file = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $bytes = [IO.File]::ReadAllBytes($file)
    }
    catch { throw 'CAT-001 Cannot read group-catalog.json. Check the file and permissions.' }
}

try {
    if ($PSCmdlet.ParameterSetName -eq 'File') {
        $json = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    }
    if ($json.StartsWith([char]0xFEFF)) { $json = $json.Substring(1) }
    $document = [JsonDocument]::Parse($json, [JsonDocumentOptions]::new())
}
catch { throw 'CAT-002 The catalogue must contain valid UTF-8 JSON.' }

try {
    $root = $document.RootElement
    if ($root.ValueKind -ne [JsonValueKind]::Array) { throw 'CAT-003 The catalogue must be an array.' }
    if (!$root.GetArrayLength()) { throw 'CAT-004 The catalogue must contain at least one group.' }

    $required = [string[]]@('GroupId', 'DisplayName', 'Owner', 'Status')
    $comparer = [StringComparer]::OrdinalIgnoreCase
    $groups = [List[object]]::new()
    $byId = [Dictionary[string,object]]::new($comparer)
    $byName = [Dictionary[string,object]]::new($comparer)
    foreach ($entry in $root.EnumerateArray()) {
        $number = $groups.Count + 1
        if ($entry.ValueKind -ne [JsonValueKind]::Object) {
            throw "CAT-005 Entry $number must be an object."
        }

        # Check decoded keys before conversion can discard a repeated property.
        $fields = [Dictionary[string,JsonElement]]::new($comparer)
        foreach ($property in $entry.EnumerateObject()) {
            if (!$fields.TryAdd($property.get_Name(), $property.Value)) {
                throw "CAT-012 Entry $number contains a duplicate property."
            }
        }
        foreach ($key in $fields.Keys) {
            if ([array]::IndexOf($required, $key) -lt 0) {
                throw "CAT-011 Entry $number contains an unsupported property."
            }
        }
        $values = [ordered]@{}
        foreach ($key in $required) {
            if (!$fields.ContainsKey($key)) { throw "CAT-006 Entry $number is missing $key." }
            $field = $fields[$key]
            if ($field.ValueKind -ne [JsonValueKind]::String -or [string]::IsNullOrWhiteSpace($field.GetString())) {
                throw "CAT-007 Entry $number requires a non-empty string for $key."
            }
            $values[$key] = $field.GetString()
        }
        if (!$values.Status.Equals('Active') -and !$values.Status.Equals('Retired')) {
            throw "CAT-010 Entry $number requires Status to be Active or Retired."
        }
        $group = [pscustomobject]@{
            GroupId     = $values.GroupId.Trim()
            DisplayName = $values.DisplayName.Trim()
            Owner       = $values.Owner.Trim()
            Status      = $values.Status
        }

        # One namespace per key across both lifecycle states, regardless of order.
        if (!$byId.TryAdd($group.GroupId, $group)) {
            throw "CAT-008 Entry $number has a duplicate GroupId. Retired IDs remain reserved."
        }
        if (!$byName.TryAdd($group.DisplayName, $group)) {
            throw "CAT-009 Entry $number has a duplicate DisplayName. Retired names remain reserved."
        }
        $groups.Add($group)
    }
}
catch [System.Management.Automation.MethodInvocationException] {
    # JsonDocument can defer decoding malformed Unicode escapes until field access.
    throw 'CAT-002 Cannot decode catalogue JSON.'
}
finally { $document.Dispose() }

# Publish only after every entry has passed validation.
[pscustomobject]@{
    Groups = $groups.ToArray()
    ById   = $byId
    ByName = $byName
}
