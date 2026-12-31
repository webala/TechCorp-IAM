#Requires -Version 7.4
using namespace System.Collections.Generic
using namespace System.IO
using namespace System.Security.Cryptography
using namespace System.Text.Json

<#
.SYNOPSIS
    Produce a read-only security assessment from one validated lab snapshot.
.PARAMETER ExportFormat
    Optionally publish Json, Csv or Both in reports/<RunId>. Default is memory only.
.PARAMETER ProjectRoot
    Absolute workspace containing data/ and reports/. Scripts always run from this installation.
.EXAMPLE
    $report = ./scripts/New-IdentitySecurityReport.ps1 -ExportFormat Both
    $report.Summary
    $report.Findings | Where-Object Severity -eq Critical
#>
[CmdletBinding()]
param(
    [Alias('Export')]
    [ValidateSet('None','Json','Csv','Both')]
    [string]$ExportFormat = 'None',
    [ValidateNotNullOrEmpty()]
    [string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GroupPolicy.ps1')
$timer = [Diagnostics.Stopwatch]::StartNew()
$runId = 'RUN-' + [guid]::NewGuid().ToString('N')
if (![Path]::IsPathFullyQualified($ProjectRoot) -or ![Directory]::Exists($ProjectRoot) -or
    ([File]::GetAttributes($ProjectRoot) -band [FileAttributes]::ReparsePoint)) {
    throw 'Expected an absolute project directory without a link.'
}
$dataPath = Join-Path $ProjectRoot 'data'
$policies = 'role-mappings.json','privileged-groups.json','sod-rules.json','group-catalog.json','sod-requirements.json'
$files = @('report-baseline.json','employees.csv','memberships.csv') + $policies
$levels = [string[]]@('Critical','High','Medium','Low','Informational')
$comparer = [StringComparer]::OrdinalIgnoreCase

function Read-ReportBaseline {
    param([string]$Json)
    # Count properties before lookup so repeated keys cannot shadow reviewed values.
    $doc = [JsonDocument]::Parse($Json, [JsonDocumentOptions]::new())
    try {
        $root = $doc.RootElement
        $pins = $root.GetProperty('PolicySha256')
        if (@($root.EnumerateObject()).Count -ne 3 -or @($pins.EnumerateObject()).Count -ne $policies.Count) {
            throw 'Unexpected baseline fields.'
        }
        $baseline = @{ PolicySha256 = @{} }
        foreach ($key in 'EmployeeCount','MembershipCount') {
            $value = $root.GetProperty($key).GetInt64()
            if ($value -lt 1) { throw 'Invalid baseline count.' }
            $baseline[$key] = $value
        }
        foreach ($policy in $policies) {
            $baseline.PolicySha256[$policy] = $pins.GetProperty($policy).GetString()
        }
        return $baseline
    }
    finally { $doc.Dispose() }
}

function Assert-UnknownMemberships {
    param($Observed, $Records, [switch]$DirectoryOnly)

    foreach ($row in $Records) {
        $expected = $null
        if (!$Observed.Remove($row.EmployeeId, [ref]$expected)) {
            if ($row.UnknownObservedGroups.Count) { throw 'Unexpected unknown membership.' }
            continue
        }
        $unknown = Get-EvidenceGroupSet $row.UnknownObservedGroups
        if (!$expected.SetEquals($unknown) -or !$expected.IsSubsetOf($row.ActualGroups)) {
            throw 'Unknown membership evidence differs from the directory.'
        }
        if ($DirectoryOnly -or $null -eq $row.IsCompliant) { continue }
        if ($row.IsCompliant -or !$expected.IsSubsetOf($row.ExcessGroups) -or
            $expected.Overlaps($row.ExpectedGroups) -or $expected.Overlaps($row.MatchedGroups)) {
            throw 'Unknown membership treated as approved access.'
        }
    }
}

function Get-VerifiedSoDCoverage {
    param($Coverage)

    # Derive the expected success contract before handing the isolated projection to the validator.
    # Decisions are unique and scoped. A full count therefore covers every unordered pair.
    $size = $Coverage.Scope.Count
    $pairs = [int]([long]$size * ($size - 1) / 2)
    $aligned = $Coverage.Decisions.Count -eq $pairs
    $required = 0
    foreach ($entry in $Coverage.Decisions.GetEnumerator()) {
        if ($entry.Value.Decision -eq 'Permitted') { continue }
        $required++
        $rule = $null
        if ($entry.Value.Decision -ne 'Prohibited' -or
            !$Coverage.Rules.TryGetValue($entry.Key,[ref]$rule) -or
            $rule.Severity -cne $entry.Value.Severity) { $aligned = $false }
    }
    $expected = [ordered]@{
        ScopeCount=$size; PairCount=$pairs; DecisionCount=$pairs
        RequiredRuleCount=$required; RuleCount=$required; FindingCount=0
    }
    $ruleCount = $Coverage.Rules.Count
    $results = @(& (Join-Path $PSScriptRoot 'Test-SoDPolicyCompleteness.ps1') -Snapshot $Coverage)
    if (!$aligned -or $ruleCount -ne $required -or $results.Count -ne 1) {
        throw 'Incomplete SoD assessment.'
    }
    $result = $results[0]
    # Only the documented scalar counts, verdict and findings array are valid evidence.
    $properties = @($result.PSObject.Properties)
    if ($properties.Count -ne ($expected.Count + 2)) { throw 'Unexpected coverage fields.' }
    foreach ($property in $properties) {
        if ($property.MemberType -ne 'NoteProperty' -or
            (!$expected.Contains($property.Name) -and $property.Name -notin 'IsComplete','Findings')) {
            throw 'Unexpected coverage field.'
        }
    }
    if ($result.IsComplete -isnot [bool] -or !$result.IsComplete -or
        $result.Findings -isnot [array] -or $result.Findings.Count) { throw 'Invalid SoD coverage verdict.' }
    foreach ($key in $expected.Keys) {
        if ($result.$key -isnot [int] -or $result.$key -ne $expected[$key]) {
            throw 'Inconsistent SoD coverage counts.'
        }
    }
    $expected.IsComplete = $true
    [pscustomobject]$expected
}

function Read-ReportSnapshot {
    if ([File]::GetAttributes($dataPath) -band [FileAttributes]::ReparsePoint) { throw 'Linked data directory.' }
    $text = @{}
    $hashes = [ordered]@{}
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    foreach ($file in $files) {
        $path = Join-Path $dataPath $file
        if ([File]::GetAttributes($path) -band [FileAttributes]::ReparsePoint) { throw 'Linked input.' }
        $bytes = [File]::ReadAllBytes($path)
        $hashes[$file] = [Convert]::ToHexString([SHA256]::HashData($bytes))
        $text[$file] = $utf8.GetString($bytes)
        # Import-GroupCatalog handles its own optional BOM on both input paths.
        if ($file -ne 'group-catalog.json') { $text[$file] = $text[$file].TrimStart([char]0xFEFF) }
    }
    # The baseline must be reviewed independently of the files being checked.
    $baseline = Read-ReportBaseline $text['report-baseline.json']
    foreach ($policy in $policies) {
        $approved = $baseline.PolicySha256[$policy]
        if ($approved -isnot [string] -or !$comparer.Equals($approved, $hashes[$policy])) {
            throw 'Unapproved policy.'
        }
    }

    # Validate the captured inputs before invoking reconciliation or either detector.
    $counts = @{ EmployeeCount = $baseline.EmployeeCount; MembershipCount = $baseline.MembershipCount }
    $data = & (Join-Path $PSScriptRoot 'Import-IdentityData.ps1') -SourceText $text `
        -ReportCounts $counts -AllowEmptyRoleGroups
    $coverage = Get-VerifiedSoDCoverage $data.CoverageInput
    $approvedRules = [Dictionary[string,object]]::new($comparer)
    foreach ($rule in $data.ConflictRules) { $approvedRules.Add($rule.RuleId, $rule) }

    # Preserve a separate reference before comparison can change or omit any evidence.
    $unknown = [Dictionary[string,HashSet[string]]]::new($comparer)
    foreach ($membership in $data.Memberships) {
        $name = $membership.GroupName.Trim()
        if ($data.GroupIndex.ContainsKey($name)) { continue }
        $id = $membership.EmployeeId.Trim()
        if (!$unknown.ContainsKey($id)) { $unknown.Add($id, [HashSet[string]]::new($comparer)) }
        [void]$unknown[$id].Add($name)
    }

    # Share only the read-only catalogue index and the identity inputs needed for comparison.
    $comparison = [pscustomobject]@{
        PSTypeName = 'TechCorp.ReconciliationInput'
        Employees = $data.Employees
        Memberships = $data.Memberships
        RoleMappings = $data.RoleMappings
        GroupIndex = $data.GroupIndex
    }
    $directoryOnly = $null
    $employees = @(& (Join-Path $PSScriptRoot 'Compare-IdentityAccess.ps1') `
        -Snapshot $comparison -DirectoryOnly ([ref]$directoryOnly))
    if ($employees.Count -ne $baseline.EmployeeCount -or $directoryOnly -isnot [array]) {
        throw 'Incomplete comparison.'
    }
    Assert-UnknownMemberships -Observed $unknown -Records $employees
    Assert-UnknownMemberships -Observed $unknown -Records $directoryOnly -DirectoryOnly
    if ($unknown.Count) { throw 'An identity with unknown memberships was omitted.' }
    [pscustomobject]@{
        Employees = $employees
        GroupIndex = $data.GroupIndex
        ApprovedRules = $approvedRules
        PrivilegedGroups = $data.PrivilegedGroups
        DirectoryOnly = $directoryOnly
        PrivilegedPolicy = $text['privileged-groups.json']
        ConflictPolicy = $text['sod-rules.json']
        SourceSha256 = $hashes
        SoDCompleteness = $coverage
    }
}

# Rebuild each mutable container. Clone is sufficient for these arrays because
# their elements are strings. Never forward a reconciliation row or its arrays.
function Copy-ObservedIdentities {
    param([object[]]$Identities)
    foreach ($identity in $Identities) {
        [pscustomobject]@{
            EmployeeId = $identity.EmployeeId
            ActualGroups = $identity.ActualGroups.Clone()
        }
    }
}

function New-ExceptionDetectorInput {
    param($Reference)
    [pscustomobject]@{
        PrivilegedPolicy = $Reference.PrivilegedPolicy
        GroupIndex = $Reference.GroupIndex
        DirectoryOnly = @(Copy-ObservedIdentities $Reference.DirectoryOnly)
        Employees = @(
            foreach ($employee in $Reference.Employees) {
                if ($null -ne $employee.IsCompliant) { continue }
                [pscustomobject]@{
                    EmployeeId = $employee.EmployeeId
                    EmploymentStatus = $employee.EmploymentStatus
                    IsCompliant = $null  # Existing detector contract for unresolved employees.
                    Findings = $employee.Findings.Clone()
                    ActualGroups = $employee.ActualGroups.Clone()
                }
            }
        )
    }
}

function New-ConflictDetectorInput {
    param($Reference)
    [pscustomobject]@{
        ConflictPolicy = $Reference.ConflictPolicy
        GroupIndex = $Reference.GroupIndex
        Employees = @(Copy-ObservedIdentities $Reference.Employees)
        DirectoryOnly = @(Copy-ObservedIdentities $Reference.DirectoryOnly)
    }
}

function New-ReportFinding {
    param(
        [string]$EmployeeId, [string]$Category, [string]$Finding, [string]$Severity,
        [string[]]$Groups, [string]$Action, [bool]$Investigate = $true, $RuleId = $null
    )
    if ([string]::IsNullOrWhiteSpace($EmployeeId) -or [string]::IsNullOrWhiteSpace($Action) -or
        $null -eq $Groups -or [array]::IndexOf($levels, $Severity) -lt 0) { throw 'Invalid finding.' }
    # Escape the delimiter in the employee component. Finding codes are unique
    # across categories and only SOD_VIOLATION can have a rule suffix.
    $key = [uri]::EscapeDataString($EmployeeId.Trim().ToUpperInvariant()).Replace('-', '%2D')
    $id = "$key-$Finding"
    if ($null -ne $RuleId) {
        if ($RuleId -isnot [string] -or [string]::IsNullOrWhiteSpace($RuleId)) { throw 'Missing rule ID.' }
        $id += '-' + [uri]::EscapeDataString($RuleId.Trim().ToUpperInvariant())
    }
    if (!$seen.Add($id)) { throw 'Duplicate security finding.' }
    foreach ($group in $Groups) {
        if (!$snapshot.GroupIndex.ContainsKey($group)) {
            $Action += ' Ask the directory owner to verify grants absent from the group catalogue.'
            break
        }
    }
    [pscustomobject]@{
        FindingId = $id
        EmployeeId = $EmployeeId
        Category = $Category
        Finding = $Finding
        Severity = $Severity
        RuleId = $RuleId
        AffectedGroups = $Groups
        RequiresInvestigation = $Investigate
        RecommendedAction = $Action
        RemediationPerformed = $false
    }
}

function Get-EvidenceGroupSet {
    # Validate before PowerShell can coerce nulls or numbers to strings.
    param($Groups)
    if ($Groups -isnot [array]) { throw 'Expected an array of group names.' }
    $set = [HashSet[string]]::new($comparer)
    foreach ($group in $Groups) {
        if ($group -isnot [string] -or [string]::IsNullOrWhiteSpace($group) -or !$set.Add($group.Trim())) {
            throw 'Invalid or repeated group in detector evidence.'
        }
    }
    return ,$set
}

function Assert-ExceptionEvidence {
    param($Item, $Source, [string]$Reason)
    $groups = Get-EvidenceGroupSet $Item.ActualGroups
    if (!$groups.SetEquals($Source.ActualGroups)) { throw 'Exception memberships differ from the snapshot.' }
    $privilegedEvidence = Get-EvidenceGroupSet $Item.PrivilegedGroups
    $groups.IntersectWith($privileged)
    if (!$privilegedEvidence.SetEquals($groups)) { throw 'Incorrect privileged membership evidence.' }

    $expected = $Reason
    $severity = 'High'
    if ($Reason -eq 'ORPHANED_IDENTITY') {
        if ($null -ne $Item.EmploymentStatus -or !$Source.ActualGroups.Count) { throw 'Invalid orphan evidence.' }
        if ($groups.Count) { $severity = 'Critical' }
    }
    else {
        if ($Item.EmploymentStatus -isnot [string] -or !$comparer.Equals($Item.EmploymentStatus, $Source.EmploymentStatus)) {
            throw 'Incorrect employment status.'
        }
        switch ($Reason) {
            'PENDING_TERMINATION_REVIEW' {
                if ($Source.ActualGroups.Count) {
                    $expected = 'TERMINATED_WITH_ACCESS'
                    if ($groups.Count) { $severity = 'Critical' }
                }
                else {
                    $expected = 'TERMINATED_NO_GROUP_ACCESS'
                    $severity = 'Informational'
                }
            }
            'UNKNOWN_ROLE'   { $severity = 'Medium' }
            'INVALID_STATUS' { $severity = 'High' }
            default { throw 'Unexpected reconciliation reason.' }
        }
    }
    if ($Item.Finding -isnot [string] -or ![StringComparer]::Ordinal.Equals($Item.Finding, $expected) -or
        $Item.Severity -isnot [string] -or ![StringComparer]::Ordinal.Equals($Item.Severity, $severity) -or
        $Item.RequiresInvestigation -isnot [bool] -or $Item.RequiresInvestigation -ne ($severity -ne 'Informational') -or
        $Item.RemediationPerformed -isnot [bool] -or $Item.RemediationPerformed) {
        throw 'Exception classification contradicts the snapshot.'
    }
}

function Get-NormalisedFindings {
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
    $unresolved = [Dictionary[string,string]]::new($comparer)
    $identities = [Dictionary[string,object]]::new($comparer)
    foreach ($employee in $snapshot.Employees) {
        $id = $employee.EmployeeId
        if (!$identities.TryAdd($id, $employee)) { throw 'Duplicate employee.' }
        if ($null -eq $employee.IsCompliant) {
            if ($employee.Findings.Count -ne 1) { throw 'Ambiguous reconciliation reason.' }
            $unresolved.Add($id, $employee.Findings[0])
            continue
        }
        $missing = $employee.MissingGroups
        $excess = $employee.ExcessGroups
        if ($employee.IsCompliant -isnot [bool] -or $employee.IsCompliant -ne (!$missing.Count -and !$excess.Count)) {
            throw 'Contradictory compliance result.'
        }
        if ($missing.Count) {
            New-ReportFinding -EmployeeId $id -Category AccessDrift -Finding MISSING_ACCESS -Severity Medium `
                -Groups $missing -Action 'Confirm the role and obtain approval before restoring missing access.'
        }
        if ($excess.Count) {
            $severity = if ($privileged.Overlaps([string[]]$excess)) { 'Critical' } else { 'High' }
            New-ReportFinding -EmployeeId $id -Category AccessDrift -Finding EXCESS_ACCESS -Severity $severity `
                -Groups $excess -Action 'Review grants with the access owner and obtain approval before removing excess access.'
        }
    }
    foreach ($entry in $snapshot.DirectoryOnly) {
        if (!$identities.TryAdd($entry.EmployeeId, $entry)) { throw 'Duplicate directory identity.' }
        $unresolved.Add($entry.EmployeeId, 'ORPHANED_IDENTITY')
    }

    # Exactly one final exception must cover each unresolved or directory-only ID.
    foreach ($item in $exceptions) {
        if ($item.EmployeeId -isnot [string] -or !$unresolved.ContainsKey($item.EmployeeId)) {
            throw 'Unexpected exception.'
        }
        $source = $identities[$item.EmployeeId]
        Assert-ExceptionEvidence $item $source $unresolved[$item.EmployeeId]
        [void]$unresolved.Remove($item.EmployeeId)
        New-ReportFinding -EmployeeId $source.EmployeeId -Category IdentityException -Finding $item.Finding `
            -Severity $item.Severity -Groups $source.ActualGroups -Investigate $item.RequiresInvestigation -Action $item.RecommendedAction
    }
    if ($unresolved.Count) { throw 'Missing classification.' }

    foreach ($hit in $conflicts) {
        if ($hit.EmployeeId -isnot [string] -or !$identities.ContainsKey($hit.EmployeeId) -or
            $hit.Finding -isnot [string] -or ![StringComparer]::Ordinal.Equals($hit.Finding, 'SOD_VIOLATION') -or
            $hit.RuleId -isnot [string] -or !$approvedRules.ContainsKey($hit.RuleId.Trim()) -or
            $hit.RequiresInvestigation -isnot [bool] -or !$hit.RequiresInvestigation -or
            $hit.RemediationPerformed -isnot [bool] -or $hit.RemediationPerformed) { throw 'Invalid conflict.' }

        $rule = $approvedRules[$hit.RuleId.Trim()]
        $source = $identities[$hit.EmployeeId]
        $pair = Get-EvidenceGroupSet $hit.ConflictingGroups
        if ($pair.Count -ne 2 -or !$pair.SetEquals($rule.Groups) -or !$pair.IsSubsetOf($source.ActualGroups) -or
            $hit.Severity -isnot [string] -or !$comparer.Equals($rule.Severity, $hit.Severity)) {
            throw 'Conflict evidence does not match the rule and observed memberships.'
        }
        New-ReportFinding -EmployeeId $source.EmployeeId -Category SeparationOfDuties -Finding SOD_VIOLATION `
            -RuleId $rule.RuleId -Severity $hit.Severity -Groups $rule.Groups.Clone() `
            -Action 'Investigate the conflicting duties with both process owners and review assignment history.'
    }
}

function Get-ReportSummary {
    $severityCounts = [ordered]@{}
    $highestCounts = [ordered]@{}
    foreach ($level in $levels) {
        $severityCounts[$level] = 0
        $highestCounts[$level] = 0
    }
    $categories = [ordered]@{ AccessDrift = 0; IdentityException = 0; SeparationOfDuties = 0 }
    $investigate = 0
    foreach ($item in $findings) {
        $severityCounts[$item.Severity]++
        $categories[$item.Category]++
        if ($item.RequiresInvestigation) { $investigate++ }
        $id = $item.EmployeeId
        if (!$risk.ContainsKey($id)) {
            $risk.Add($id, [pscustomobject]@{ EmployeeId = $id; HighestSeverity = $item.Severity; FindingCount = 0 })
        }
        $entry = $risk[$id]
        $entry.FindingCount++
        if ([array]::IndexOf($levels, $item.Severity) -lt [array]::IndexOf($levels, $entry.HighestSeverity)) {
            $entry.HighestSeverity = $item.Severity
        }
    }
    foreach ($entry in $risk.Values) { $highestCounts[$entry.HighestSeverity]++ }

    $evaluated = $compliant = 0
    foreach ($employee in $snapshot.Employees) {
        if ($null -ne $employee.IsCompliant) { $evaluated++ }
        if ($employee.IsCompliant) { $compliant++ }
    }
    $rate = if ($evaluated) { [math]::Round(100.0 * $compliant / $evaluated, 2) } else { $null }
    [pscustomobject]@{
        TotalIdentities = $snapshot.Employees.Count + $snapshot.DirectoryOnly.Count
        TotalEmployees = $snapshot.Employees.Count
        DirectoryOnlyIdentities = $snapshot.DirectoryOnly.Count
        EvaluatedEmployees = $evaluated
        UnevaluatedEmployees = $snapshot.Employees.Count - $evaluated
        CompliantEmployees = $compliant
        NonCompliantEmployees = $evaluated - $compliant
        ComplianceRate = $rate
        TotalFindings = $findings.Count
        AffectedIdentities = $risk.Count
        InvestigationRequired = $investigate
        CriticalIdentities = $highestCounts.Critical
        FindingsBySeverity = $severityCounts
        FindingsByCategory = $categories
        IdentitiesByHighestSeverity = $highestCounts
    }
}

try {
    $stage = 'source validation, baseline checks and reconciliation'
    $snapshot = Read-ReportSnapshot
    # The report owns this reference for validation, aggregation and rehashing.
    # Build each transient input at the call site only when its detector runs.
    $approvedRules = $snapshot.ApprovedRules
    $privileged = $snapshot.PrivilegedGroups
    $stage = 'identity exception detection'
    $reportedPolicy = $null
    $exceptions = @(& (Join-Path $PSScriptRoot 'Find-IdentityExceptions.ps1') `
        -Snapshot (New-ExceptionDetectorInput $snapshot) -PrivilegedGroups ([ref]$reportedPolicy))
    if ($reportedPolicy -isnot [HashSet[string]] -or !$privileged.Count -or !$privileged.SetEquals($reportedPolicy)) {
        throw 'Missing or inconsistent privilege policy.'
    }
    $stage = 'access conflict detection'
    $completed = $false
    $conflicts = @(& (Join-Path $PSScriptRoot 'Find-AccessConflicts.ps1') `
        -Snapshot (New-ConflictDetectorInput $snapshot) -Completed ([ref]$completed))
    if ($completed -isnot [bool] -or !$completed) { throw 'Incomplete assessment.' }
    $stage = 'finding validation and risk aggregation'
    $findings = @(Get-NormalisedFindings)
    $risk = [Dictionary[string,object]]::new($comparer)
    $summary = Get-ReportSummary

    $stage = 'snapshot consistency checks'
    foreach ($file in $files) {
        $current = Get-FileHash -LiteralPath (Join-Path $dataPath $file) -Algorithm SHA256
        if ($current.Hash -cne $snapshot.SourceSha256[$file]) { throw 'Changed input.' }
    }
    $report = [pscustomobject]@{
        Metadata = [pscustomobject]@{
            RunId = $runId
            GeneratedAtUtc = [DateTime]::UtcNow.ToString('o')
            SchemaVersion = '1.0.0'
            ExecutionStatus = 'Success'
            DurationMs = $timer.ElapsedMilliseconds
            ControlsExecuted = @('AccessDrift','IdentityException','SeparationOfDuties')
            DataSources = $files
            SourceSha256 = $snapshot.SourceSha256
            SoDCompleteness = $snapshot.SoDCompleteness
        }
        Summary = $summary
        Findings = $findings
        IdentityRisk = @($risk.Values)
    }
    if ($ExportFormat -ne 'None') {
        $stage = 'private report export'
        . (Join-Path $PSScriptRoot 'Export-IdentityReport.ps1')
        Export-IdentityReport -Report $report -Format $ExportFormat -ProjectRoot $ProjectRoot
    }
    $report
}
catch {
    throw "Security report stopped during $stage. No successful report was returned."
}
