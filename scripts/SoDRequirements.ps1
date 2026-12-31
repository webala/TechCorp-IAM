#Requires -Version 7.4
using namespace System.Collections.Generic
using namespace System.Text.Json

# Retain decoded property names until duplicates and exact field names have been checked.
function Get-RequirementFields {
    param([JsonElement]$Element, [string[]]$Required, [string[]]$Optional = @())

    if ($Element.ValueKind -ne [JsonValueKind]::Object) { throw 'Expected a requirements object.' }
    $fields = [Dictionary[string,JsonElement]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($property in $Element.EnumerateObject()) {
        $key = $property.Name
        if (!$fields.TryAdd($key, $property.Value)) { throw 'Duplicate property in requirements.' }
        if ([array]::IndexOf($Required,$key) -lt 0 -and [array]::IndexOf($Optional,$key) -lt 0) {
            throw 'Unsupported property in requirements.'
        }
    }
    foreach ($key in $Required) {
        if (!$fields.ContainsKey($key)) { throw "Missing $key in requirements." }
    }
    return $fields
}

function Get-RequirementString {
    param([JsonElement]$Element, [string]$Field)
    if ($Element.ValueKind -ne [JsonValueKind]::String -or [string]::IsNullOrWhiteSpace($Element.GetString())) {
        throw "Expected a non-empty string for $Field."
    }
    return $Element.GetString()
}

function Resolve-RequirementGroup {
    param($Catalogue, [JsonElement]$Element, [string]$Field)
    $id = (Get-RequirementString $Element $Field).Trim()
    $group = $null
    if (!$Catalogue.ById.TryGetValue($id,[ref]$group)) { throw 'Unknown group ID in requirements.' }
    if ($group.Status -ne 'Active') { throw 'Retired group ID in requirements.' }
    return $group.GroupId
}

function Get-SoDPairKey {
    # Use canonical catalogue spellings and a tuple. Punctuation inside an ID cannot join two pairs.
    param([string]$A, [string]$B)
    $order = [string]::CompareOrdinal($A,$B)
    if (!$order) { throw 'A decision requires two distinct group IDs.' }
    if ($order -gt 0) { $A,$B = $B,$A }
    return [ValueTuple[string,string]]::new($A,$B)
}

function New-SoDCoverageInput {
    param([string]$Json, $Catalogue, [hashtable]$RoleMappings, [object[]]$Rules)

    try { $document = [JsonDocument]::Parse($Json,[JsonDocumentOptions]::new()) }
    catch { throw 'Invalid JSON in sod-requirements.json.' }
    try {
        $root = Get-RequirementFields $document.RootElement @('SchemaVersion','ScopeGroupIds','Decisions')
        $version = Get-RequirementString $root['SchemaVersion'] 'SchemaVersion'
        if (!$version.Equals('1.0')) { throw 'Unsupported requirements schema version.' }
        if ($root['ScopeGroupIds'].ValueKind -ne [JsonValueKind]::Array -or
            $root['ScopeGroupIds'].GetArrayLength() -lt 2 -or $root['Decisions'].ValueKind -ne [JsonValueKind]::Array) {
            throw 'Expected at least two scope IDs and an array of decisions.'
        }

        $scope = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $root['ScopeGroupIds'].EnumerateArray()) {
            $id = Resolve-RequirementGroup $Catalogue $entry 'ScopeGroupIds'
            if (!$scope.Add($id)) { throw 'Duplicate scope group.' }
        }
        foreach ($names in $RoleMappings.psbase.Values) {
            foreach ($name in $names) {
                if (!$scope.Contains($Catalogue.ByName[$name].GroupId)) { throw 'Operational role group omitted from scope.' }
            }
        }

        $decisions = [Dictionary[ValueTuple[string,string],object]]::new()
        $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $required = 'DecisionId','GroupAId','GroupBId','Decision','BusinessRationale','DecisionOwner'
        $levels = [string[]]@('Critical','High','Medium','Low','Informational')
        foreach ($entry in $root['Decisions'].EnumerateArray()) {
            $fields = Get-RequirementFields $entry $required @('Severity')
            $id = (Get-RequirementString $fields['DecisionId'] 'DecisionId').Trim()
            if (!$seen.Add($id)) { throw 'Duplicate decision ID.' }
            foreach ($field in 'BusinessRationale','DecisionOwner') {
                $null = Get-RequirementString $fields[$field] $field
            }
            $a = Resolve-RequirementGroup $Catalogue $fields['GroupAId'] 'GroupAId'
            $b = Resolve-RequirementGroup $Catalogue $fields['GroupBId'] 'GroupBId'
            if (!$scope.Contains($a) -or !$scope.Contains($b)) { throw 'Decision outside approved scope.' }
            $key = Get-SoDPairKey $a $b
            $decision = Get-RequirementString $fields['Decision'] 'Decision'
            $severity = $null
            if ($decision.Equals('Prohibited')) {
                if (!$fields.ContainsKey('Severity')) { throw 'Prohibited decision requires a severity.' }
                $severity = Get-RequirementString $fields['Severity'] 'Severity'
                if ([array]::IndexOf($levels,$severity) -lt 0) { throw 'Unsupported decision severity.' }
            }
            elseif ($decision.Equals('Permitted') -or $decision.Equals('PendingReview')) {
                if ($fields.ContainsKey('Severity')) { throw 'Only prohibited decisions may specify severity.' }
            }
            else { throw 'Unsupported decision value.' }
            $row = [pscustomobject]@{ DecisionId=$id; Decision=$decision; Severity=$severity }
            if (!$decisions.TryAdd($key,$row)) { throw 'Duplicate pair in requirements.' }
        }
    }
    catch [System.Management.Automation.MethodInvocationException] { throw 'Invalid encoding in sod-requirements.json.' }
    finally { $document.Dispose() }

    # Project only scalar rule evidence. The report retains its own policy objects.
    $implemented = [Dictionary[ValueTuple[string,string],object]]::new()
    foreach ($rule in $Rules) {
        $a = $Catalogue.ByName[$rule.Groups[0]].GroupId
        $b = $Catalogue.ByName[$rule.Groups[1]].GroupId
        $implemented.Add((Get-SoDPairKey $a $b), [pscustomobject]@{RuleId=$rule.RuleId; Severity=$rule.Severity})
    }
    [pscustomobject]@{
        PSTypeName = 'TechCorp.SoDCoverageInput'
        Scope = $scope
        Decisions = $decisions
        Rules = $implemented
    }
}
