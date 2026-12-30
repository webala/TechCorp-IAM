#Requires -Version 7.4
using namespace System.Collections.Generic
using namespace System.Text.Json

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

function Import-ConflictRules {
    param([string]$Path)

    if ($null -eq $Snapshot -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw 'Missing configuration file sod-rules.json.'
    }
    try {
        $json = if ($null -ne $Snapshot) { $Snapshot.ConflictPolicy }
                else { Get-Content -LiteralPath $Path -Raw -Encoding utf8 }
        # Strict JSON parsing also lets us detect repeated properties before conversion.
        $document = [JsonDocument]::Parse([string]$json, [JsonDocumentOptions]::new())
    }
    catch {
        throw 'Cannot read sod-rules.json. Check file permissions and JSON syntax.'
    }

    try {
        $root = $document.RootElement
        if ($root.ValueKind -ne [JsonValueKind]::Array -or $root.GetArrayLength() -eq 0) {
            throw 'sod-rules.json must contain a non-empty array of rules.'
        }
        $levels = [string[]]@('Critical','High','Medium','Low','Informational')
        $ids = [HashSet[string]]::new($comparer)
        $pairs = [Dictionary[string, HashSet[string]]]::new($comparer)
        $number = 0
        foreach ($rule in $root.EnumerateArray()) {
            $number++
            if ($rule.ValueKind -ne [JsonValueKind]::Object) {
                throw "Rule $number must be a JSON object."
            }
            $fields = [Dictionary[string, JsonElement]]::new($comparer)
            foreach ($property in $rule.EnumerateObject()) {
                if (-not $fields.TryAdd($property.Name, $property.Value)) {
                    throw "Rule $number contains a duplicate property."
                }
            }
            foreach ($field in 'RuleId','Name','Description','Severity') {
                if (-not $fields.ContainsKey($field) -or $fields[$field].ValueKind -ne [JsonValueKind]::String -or
                    [string]::IsNullOrWhiteSpace($fields[$field].GetString())) {
                    throw "Rule $number requires a non-empty string for $field."
                }
            }
            $id = $fields['RuleId'].GetString().Trim()
            if (-not $ids.Add($id)) { throw "Rule $number has a duplicate RuleId." }
            $level = $fields['Severity'].GetString().Trim()
            $severity = $levels | Where-Object { $comparer.Equals($_, $level) }
            if ($null -eq $severity) { throw "Rule $number has an unknown severity." }

            $groups = $fields['ConflictingGroups']
            if ($null -eq $groups -or $groups.ValueKind -ne [JsonValueKind]::Array -or $groups.GetArrayLength() -ne 2) {
                throw "Rule $number requires exactly two entries in ConflictingGroups."
            }
            $names = foreach ($group in $groups.EnumerateArray()) {
                if ($group.ValueKind -ne [JsonValueKind]::String -or [string]::IsNullOrWhiteSpace($group.GetString())) {
                    throw "Rule $number requires non-empty group names."
                }
                $name = $group.GetString().Trim()
                Assert-PolicyGroup $groupIndex $name 'sod-rules.json'
                $name
            }

            # Order only the lookup keys. Keep the policy's original order for reporting.
            $a, $b = $names
            $order = $comparer.Compare($a, $b)
            if ($order -eq 0) { throw "Rule $number references the same group twice." }
            if ($order -gt 0) { $a, $b = $b, $a }
            if (-not $pairs.ContainsKey($a)) { $pairs.Add($a, [HashSet[string]]::new($comparer)) }
            if (-not $pairs[$a].Add($b)) { throw "Rule $number repeats a conflict pair." }

            [pscustomobject]@{ RuleId = $id; Severity = $severity; Groups = [string[]]$names }
        }
    }
    finally {
        $document.Dispose()
    }
}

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
$rulesPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'data/sod-rules.json'
$rules = @(Import-ConflictRules -Path $rulesPath)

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
