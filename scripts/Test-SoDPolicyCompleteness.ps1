#Requires -Version 7.4
using namespace System.IO
using namespace System.Collections.Generic

<#
.SYNOPSIS
    Compare approved SoD decisions with implemented rules, independent of observed access.
.DESCRIPTION
    Returns one result with all discrepancies. Invalid inputs stop validation.
    Standalone mode checks local policy content. The report also verifies approved hashes.
.PARAMETER Snapshot
    Internal report projection containing validated group IDs, decisions and rule severities.
.EXAMPLE
    $coverage = ./scripts/Test-SoDPolicyCompleteness.ps1
    $coverage.Findings
#>
[CmdletBinding(DefaultParameterSetName='Files')]
param(
    [Parameter(ParameterSetName='Files')]
    [string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot),
    [Parameter(Mandatory,ParameterSetName='Report')]
    [PSTypeName('TechCorp.SoDCoverageInput')]$Snapshot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'SoDRequirements.ps1')

function Read-LocalCoverageInput {
    . (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
    $dir = Join-Path $ProjectRoot 'data'
    $text = @{}
    $encoding = [Text.UTF8Encoding]::new($false,$true)
    foreach ($file in 'group-catalog.json','role-mappings.json','sod-rules.json','sod-requirements.json') {
        try { $text[$file] = $encoding.GetString([File]::ReadAllBytes((Join-Path $dir $file))) }
        catch { throw "Missing or unreadable $file." }
        if ($file -ne 'group-catalog.json') { $text[$file] = $text[$file].TrimStart([char]0xFEFF) }
    }
    $catalogue = $null
    $index = Get-PolicyGroupIndex -SourceText $text -Catalogue ([ref]$catalogue)
    $roles = Read-RoleMappings -Json $text['role-mappings.json'] -AllowEmptyRoleGroups
    $rules = @(Read-ConflictRules -Json $text['sod-rules.json'])
    Assert-PolicyReferences -Index $index -RoleMappings $roles -ConflictRules $rules
    New-SoDCoverageInput -Json $text['sod-requirements.json'] -Catalogue $catalogue -RoleMappings $roles -Rules $rules
}

function New-CoverageFinding {
    param($Code,$Key,$Decision,$Rule)
    [pscustomobject]@{
        Finding = $Code
        GroupAId = $Key.Item1
        GroupBId = $Key.Item2
        DecisionId = ${Decision}?.DecisionId
        RuleId = ${Rule}?.RuleId
        RequiredSeverity = ${Decision}?.Severity
        ImplementedSeverity = ${Rule}?.Severity
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Files') { $Snapshot = Read-LocalCoverageInput }
$scope = [string[]]$Snapshot.Scope
$findings = [List[object]]::new()
$required = 0
$pairs = 0
for ($i=0; $i -lt $scope.Count; $i++) {
    for ($j=$i+1; $j -lt $scope.Count; $j++) {
        $pairs++
        $key = Get-SoDPairKey $scope[$i] $scope[$j]
        $decision = $rule = $null
        [void]$Snapshot.Decisions.TryGetValue($key,[ref]$decision)
        [void]$Snapshot.Rules.TryGetValue($key,[ref]$rule)
        $code = $null
        if ($null -eq $decision) { $code = 'MISSING_POLICY_DECISION' }
        elseif ($decision.Decision -eq 'PendingReview') { $code = 'PENDING_POLICY_DECISION' }
        elseif ($decision.Decision -eq 'Permitted') {
            if ($null -ne $rule) { $code = 'UNAPPROVED_RULE' }
        }
        elseif ($decision.Decision -eq 'Prohibited') {
            $required++
            if ($null -eq $rule) { $code = 'MISSING_REQUIRED_RULE' }
            elseif ($rule.Severity -cne $decision.Severity) { $code = 'SEVERITY_MISMATCH' }
        }
        else { throw 'Invalid decision in coverage input.' }
        if ($code) { $findings.Add((New-CoverageFinding $code $key $decision $rule)) }
    }
}
foreach ($entry in $Snapshot.Rules.GetEnumerator()) {
    if (!$Snapshot.Scope.Contains($entry.Key.Item1) -or !$Snapshot.Scope.Contains($entry.Key.Item2)) {
        $findings.Add((New-CoverageFinding 'OUT_OF_SCOPE_RULE' $entry.Key $null $entry.Value))
    }
}

[pscustomobject]@{
    IsComplete = $findings.Count -eq 0
    ScopeCount = $scope.Count
    PairCount = $pairs
    DecisionCount = $Snapshot.Decisions.Count
    RequiredRuleCount = $required
    RuleCount = $Snapshot.Rules.Count
    FindingCount = $findings.Count
    Findings = $findings.ToArray()
}
