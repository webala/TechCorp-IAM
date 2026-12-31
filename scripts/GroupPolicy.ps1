#Requires -Version 7.4
using namespace System.Collections.Generic
using namespace System.Collections.ObjectModel
using namespace System.Text.Json

# Both SoD readers accept exactly these fields. Never trim or ignore extra keys.
$allowedConflictProperties = [HashSet[string]]::new(
    [string[]]@('RuleId','Name','Description','Severity','ConflictingGroups'),
    [StringComparer]::OrdinalIgnoreCase
)

function Read-StandalonePolicy {
    param([ValidateSet('role-mappings.json','privileged-groups.json','sod-rules.json')][string]$FileName)

    $path = Join-Path (Split-Path -Parent $PSScriptRoot) "data/$FileName"
    if (![IO.File]::Exists($path)) { throw "Missing configuration file $FileName." }
    try {
        # Match report decoding. Replacement characters could resolve to a different group.
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        return $utf8.GetString([IO.File]::ReadAllBytes($path)).TrimStart([char]0xFEFF)
    }
    catch { throw "Cannot read $FileName. Check permissions and UTF-8 encoding." }
}

function Get-ConflictRuleFields {
    param([JsonElement]$Rule, [int]$Number)

    if ($Rule.ValueKind -ne [JsonValueKind]::Object) {
        throw "Rule $Number must be a JSON object."
    }
    $fields = [Dictionary[string,JsonElement]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($property in $Rule.EnumerateObject()) {
        $key = $property.Name
        if (!$allowedConflictProperties.Contains($key)) {
            throw "Rule $Number contains an unsupported property."
        }
        if (!$fields.TryAdd($key, $property.Value)) {
            throw "Rule $Number contains a duplicate property."
        }
    }
    foreach ($key in $allowedConflictProperties) {
        if (!$fields.ContainsKey($key)) { throw "Rule $Number is missing $key." }
    }
    return $fields
}

function Get-PolicyGroupIndex {
    param([hashtable]$SourceText, [ref]$Catalogue)

    $import = Join-Path $PSScriptRoot 'Import-GroupCatalog.ps1'
    if ($null -eq $SourceText) {
        $catalog = & $import
    }
    else {
        if ($SourceText['group-catalog.json'] -isnot [string]) {
            throw 'CAT-001 Missing group-catalog.json in the captured sources.'
        }
        $catalog = & $import -Json $SourceText['group-catalog.json']
    }

    if ($null -ne $Catalogue) { $Catalogue.Value = $catalog }
    # Share only immutable names and states. Keep records and owners out of detector inputs.
    $states = [Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $catalog.Groups) { $states.Add($group.DisplayName, $group.Status) }
    return [ReadOnlyDictionary[string,string]]::new($states)
}

function Assert-PolicyGroup {
    param($Index, $Name, [string]$Policy)

    if ($Index -isnot [ReadOnlyDictionary[string,string]]) { throw 'Missing validated group index.' }
    if ($Name -isnot [string] -or [string]::IsNullOrWhiteSpace($Name)) {
        throw "$Policy requires non-empty group names."
    }
    $status = $null
    if (!$Index.TryGetValue($Name.Trim(), [ref]$status)) {
        throw "$Policy references an unknown group."
    }
    if (![string]::Equals($status, 'Active', [StringComparison]::Ordinal)) {
        throw "$Policy references a retired group."
    }
}

# Parse structure first. No group lookup may hide a later malformed rule.
function Read-RoleMappings {
    param([string]$Json, [switch]$AllowEmptyRoleGroups)

    try {
        $document = [JsonDocument]::Parse($Json, [JsonDocumentOptions]::new())
    }
    catch { throw 'Cannot import role-mappings.json. Check the file and its JSON syntax.' }

    # Enumerate every property before projecting to a dictionary. A normal JSON
    # conversion can overwrite an earlier mapping with the same decoded name.
    try {
        $roleMappings = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
        if ($document.RootElement.ValueKind -ne [JsonValueKind]::Object) {
            throw 'role-mappings.json must contain a non-empty object.'
        }
        foreach ($entry in $document.RootElement.EnumerateObject()) {
            $name = $entry.Name.Trim()
            if (!$name -or $entry.Value.ValueKind -ne [JsonValueKind]::Array) {
                throw 'Each role must have a name and an array of groups.'
            }
            if ($roleMappings.ContainsKey($name)) { throw 'Multiple role mappings resolve to the same role name.' }
            if ($entry.Value.GetArrayLength() -eq 0 -and !$AllowEmptyRoleGroups) {
                throw 'Each role must have at least one group.'
            }
            $roleMappings[$name] = [string[]]@(
                foreach ($group in $entry.Value.EnumerateArray()) {
                    if ($group.ValueKind -ne [JsonValueKind]::String -or
                        [string]::IsNullOrWhiteSpace($group.GetString())) {
                        throw 'Each mapped group must be a non-empty string.'
                    }
                    $group.GetString().Trim()
                }
            )
        }
        if (!$roleMappings.psbase.Count) { throw 'role-mappings.json must contain a non-empty object.' }
    }
    finally { $document.Dispose() }
    return $roleMappings
}

function Read-PrivilegedGroups {
    param([string]$Json)

    try { $names = [JsonSerializer]::Deserialize($Json, [string[]]) }
    catch { throw 'Cannot read privileged-groups.json. Check the file and its JSON syntax.' }
    if ($names -isnot [array] -or $names.Count -eq 0) {
        throw 'privileged-groups.json must contain a non-empty array of group names.'
    }
    $privileged = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $names) {
        if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name)) {
            throw 'Each privileged group must be a non-empty string.'
        }
        [void]$privileged.Add($name.Trim())
    }
    return ,$privileged
}

function Read-ConflictRules {
    param([string]$Json)

    $comparer = [StringComparer]::OrdinalIgnoreCase
    try {
        $document = [JsonDocument]::Parse($Json, [JsonDocumentOptions]::new())
    }
    catch { throw 'Cannot read sod-rules.json. Check file permissions and JSON syntax.' }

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
            $fields = Get-ConflictRuleFields $rule $number
            foreach ($field in 'RuleId','Name','Description','Severity') {
                if ($fields[$field].ValueKind -ne [JsonValueKind]::String -or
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
                $group.GetString().Trim()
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

function Assert-PolicyReferences {
    param($Index, [hashtable]$RoleMappings, $PrivilegedGroups, [object[]]$ConflictRules)

    if ($null -ne $RoleMappings) {
        foreach ($groups in $RoleMappings.psbase.Values) {
            foreach ($name in $groups) { Assert-PolicyGroup $Index $name 'role-mappings.json' }
        }
    }
    foreach ($name in $PrivilegedGroups) { Assert-PolicyGroup $Index $name 'privileged-groups.json' }
    foreach ($rule in $ConflictRules) {
        foreach ($name in $rule.Groups) { Assert-PolicyGroup $Index $name 'sod-rules.json' }
    }
}
