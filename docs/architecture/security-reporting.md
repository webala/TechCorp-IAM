# Identity security reporting

[New-IdentitySecurityReport.ps1](../../scripts/New-IdentitySecurityReport.ps1) combines access drift, identity exceptions and separation of duties (SoD) violations from one reconciliation run. It reports both the number of security conditions and the number of identities that need attention. It never changes entitlements.

In the synthetic lab, `EMP006` holds an unexpected administrator group and a prohibited combination of groups. Those are **two Critical findings for one identity**. Removing duplicate employee IDs from the findings would hide a condition. Counting every finding as a separate person would overstate the population at risk.

## Run the report

Use PowerShell 7.4 or later from the repository root. The default command returns an object in memory and writes no report files.

```powershell
$report = ./scripts/New-IdentitySecurityReport.ps1
$report.Metadata
$report.Summary
$report.Findings | Where-Object Severity -eq 'Critical'
$report.IdentityRisk | Where-Object EmployeeId -eq 'EMP006'
```

## One snapshot for three controls

```mermaid
flowchart TD
    S["HR and directory exports plus three policies"] --> V{"Baseline and policy hashes valid?"}
    B["Reviewed report baseline"] --> V
    V -->|No| Stop["Stop without publishing a report"]
    V -->|Yes| R["Reconcile once and retain directory-only identities"]
    R --> T{"Inputs valid and row counts match?"}
    T -->|No| Stop
    T -->|Yes| A["Group missing and excess access"]
    T -->|Yes| E["Classify exceptions and unmatched IDs"]
    T -->|Yes| C["Check observed groups for SoD conflicts"]
    A --> G{"All controls complete?"}
    E --> G
    C --> G
    G -->|No| Stop
    G -->|Yes| F{"Normalised finding IDs unique?"}
    F -->|No| Stop
    F -->|Yes| H["Summarise findings and highest risk per identity"]
    H --> U{"Source hashes unchanged?"}
    U -->|No| Stop
    U -->|Yes| O["Optionally export files and return report"]
```

The report captures the source data in memory. The [reconciliation engine](identity-reconciliation.md) builds the membership index once. The [exception detector](identity-exceptions.md) and [conflict detector](access-conflicts.md) consume the same employee results and directory-only records. Sharing these results avoids two additional comparisons and prevents the detectors from independently reading different exports. The trade-off is memory for the captured files, comparison results and findings.

Each unresolved or directory-only identity must have exactly one final exception. The exception detector also returns the validated privileged group set. The conflict detector signals completion even when it finds no violations. The engine checks source fingerprints again before accepting the report. A baseline mismatch, failed control, duplicate finding ID or inconsistent snapshot invalidates the run. Never interpret a failed run as zero findings or carry forward yesterday's compliance rate.

### Baseline and ownership

The [report baseline](../../data/report-baseline.json) records `EmployeeCount` and `MembershipCount` as source row counts before group deduplication. The lab expects eight HR records and nine membership rows. Its `PolicySha256` entries cover the exact bytes of [role mappings](../../data/role-mappings.json), [privileged groups](../../data/privileged-groups.json) and [SoD rules](../../data/sod-rules.json).

To review a baseline change, follow these steps.

1. Ask HR and directory owners to confirm the export scope, effective time and independent source totals. Investigate missing pages, filters and unusual differences before accepting a new total.
2. Have the business and security owners review changes to approved groups, privileged classifications and conflicting pairs. Compare the proposed files with the approved revisions. A formatting or line-ending change also changes the file hash.
3. Calculate SHA-256 hashes of the approved files and submit the new counts and fingerprints through a reviewed pull request. Rerun the report after approval. Never regenerate the baseline automatically from a rejected export.

The baseline reader requires exactly these two counts and the three named policy fingerprints under `PolicySha256`. It rejects repeated or unexpected fields. The following read-only check displays candidate fingerprints for comparison with the approved revision.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @(
    './data/role-mappings.json'
    './data/privileged-groups.json'
    './data/sod-rules.json'
) | Select-Object Path, Hash
```

Matching totals cannot detect an equally sized set of substituted records or a stale export. Stable file hashes during the run cannot establish that HR and the directory exported at the same time. Protect the approved baseline independently because someone who can replace both a policy and its expected hash can conceal a change.

## Findings and identity risk

Every item in `Findings` follows the same schema.

| Field | Meaning |
| --- | --- |
| `FindingId` | Stable string identifying the condition across runs |
| `EmployeeId` | Identity correlation key, including directory-only IDs |
| `Category`, `Finding` | Control family and condition code |
| `Severity` | Risk level for this condition |
| `RuleId` | SoD rule identifier or `null` |
| `AffectedGroups` | Array of group names, including `[]` when empty |
| `RequiresInvestigation` | Boolean indicating whether analyst review is required |
| `RecommendedAction` | Proposed response for the analyst |
| `RemediationPerformed` | Always `false` |

| Category | Finding | Severity and grouping |
| --- | --- | --- |
| `AccessDrift` | `MISSING_ACCESS` | Medium. Collect all missing approved groups for the employee. |
| `AccessDrift` | `EXCESS_ACCESS` | High, raised to Critical when any **excess** group is privileged. Collect all excess groups together. |
| `IdentityException` | `TERMINATED_WITH_ACCESS`, `ORPHANED_IDENTITY` | High, raised to Critical when an observed group is privileged. |
| `IdentityException` | `TERMINATED_NO_GROUP_ACCESS` | Informational. No investigation flag. |
| `IdentityException` | `UNKNOWN_ROLE`, `INVALID_STATUS` | Medium for an unknown role and High for an invalid status. |
| `SeparationOfDuties` | `SOD_VIOLATION` | Preserve the [configured severity](sod-rules.md) and emit one finding per violated rule. |

An employee can have both drift findings. Compliant employees generate no drift. The exception detector classifies unresolved results and supplies the severity and investigation flag. Its final termination finding replaces `PENDING_TERMINATION_REVIEW`. SoD checks use actual memberships across every identity category, even when compliance is unknown.

### Tracking a condition over time

The stable ID combines the employee ID and finding code with a hyphen, appending the rule ID for SoD violations. The engine trims identity and rule IDs, converts them to invariant uppercase and URI-escapes them. It also escapes hyphens inside the employee ID as `%2D` to protect the field boundary. Rule ID hyphens remain readable.

For `EMP006`, the two IDs are `EMP006-EXCESS_ACCESS` and `EMP006-SOD_VIOLATION-SOD-002`. The same condition keeps its ID across dates, changes in severity and changes to the affected groups. Compare the evidence as well as the ID when reviewing recurrence. Reusing an employee or rule ID for a new purpose can mislead historical comparisons.

## Reading the executive summary

`IdentityRisk` has one entry per affected identity with `EmployeeId`, `FindingCount` and `HighestSeverity`. The precedence is Critical, High, Medium, Low, then Informational. Each identity contributes to exactly one highest-severity bucket.

| Summary metric | Synthetic result | Interpretation |
| --- | ---: | --- |
| `TotalIdentities` | 9 | Distinct IDs in HR or directory memberships |
| `TotalEmployees` | 8 | HR records |
| `DirectoryOnlyIdentities` | 1 | Membership IDs absent from HR |
| `EvaluatedEmployees` | 6 | Employees with a Boolean compliance result |
| `UnevaluatedEmployees` | 2 | Employees with unresolved compliance |
| `CompliantEmployees` | 2 | Evaluated employees with matching access |
| `NonCompliantEmployees` | 4 | Evaluated employees with drift |
| `ComplianceRate` | 33.33% | 100 × 2 ÷ 6, rounded to two decimal places. A zero denominator produces `null`. |
| `TotalFindings` | 9 | All distinct conditions |
| `AffectedIdentities` | 7 | Distinct IDs with findings |
| `InvestigationRequired` | 9 | Findings flagged for analyst review |
| `CriticalIdentities` | 2 | Distinct IDs with at least one Critical finding |

`FindingsByCategory` contains four `AccessDrift`, three `IdentityException` and two `SeparationOfDuties` findings. The severity breakdown illustrates how counting people changes the totals.

| Metric | Critical | High | Medium | Low | Informational |
| --- | ---: | ---: | ---: | ---: | ---: |
| `FindingsBySeverity` | 3 | 3 | 3 | 0 | 0 |
| `IdentitiesByHighestSeverity` | 2 | 2 | 3 | 0 | 0 |

## Exports and evidence handling

Choose one export mode per run. Each invocation creates a separate `RunId`. Use `Both` to obtain JSON and CSV from the same snapshot.

```powershell
$report = ./scripts/New-IdentitySecurityReport.ps1 -ExportFormat Json
$report = ./scripts/New-IdentitySecurityReport.ps1 -ExportFormat Csv
$report = ./scripts/New-IdentitySecurityReport.ps1 -ExportFormat Both
```

The run directory is `reports/<RunId>/`. Each `Metadata` object records a unique `RunId`, UTC timestamp `GeneratedAtUtc`, `SchemaVersion` of `1.0.0` and `ExecutionStatus` of `Success`. The assessment time in `DurationMs` excludes file export. `ControlsExecuted` lists successful controls. `DataSources` and `SourceSha256` record the names and fingerprints of all six inputs, including the baseline. A terminating error returns no successful report.

The [export helper](../../scripts/Export-IdentityReport.ps1) writes new files into a private staging directory, then renames the directory after all requested files and checksums are complete. Existing runs stay intact. On macOS and Linux the helper restricts new run directories and files to the owner. On Windows it sets a current-user access control list on the run directory. Protect the parent directory against unauthorised writes and use an encrypted volume. The files themselves are plaintext.

**JSON** is the primary evidence file. `report.json` preserves metadata, summary, findings, identity risk, arrays, numbers, Booleans and nulls. The exporter sets a serialisation depth of 12 and treats depth warnings as errors. After a JSON or combined export, read it back with PowerShell.

```powershell
$path = Join-Path ./reports $report.Metadata.RunId 'report.json'
$saved = Get-Content -LiteralPath $path -Raw -Encoding utf8 | ConvertFrom-Json -Depth 32
$saved.Findings.Count -eq $saved.Summary.TotalFindings
```

**CSV** provides one row per finding in `findings.csv`, with `RunId` followed by the ten finding fields. The UTF-8 file includes a byte order mark and a header even when there are no findings. The exporter joins groups with ` | `, for example `SG-Finance-Officers | SG-IT-Admins`. Empty arrays produce blank cells. Group names containing the separator make this display ambiguous. Use JSON to recover exact arrays and types.

The exporter quotes data cells, doubles embedded quotes and replaces control characters and line separators with spaces. It prefixes potentially dangerous spreadsheet values with an apostrophe in the CSV copy. For example, the synthetic ID `=Test` becomes `'=Test`. Quoting alone cannot prevent formula interpretation. Import CSV columns as text and avoid automatic type conversion when opening or resaving a report. The in-memory evidence and JSON retain original values.

**Integrity and confidentiality.** Compare exported files with `SHA256SUMS.txt` and keep an independently protected copy of the checksums. An attacker able to rewrite both reports and checksums can hide tampering. Restrict access to authorised reviewers and keep group lists out of logs.

For example, after a combined export, check the two known filenames against the manifest. For historical evidence use the protected copy of the manifest. Stop the review if a file is missing or a checksum differs.

```powershell
$folder = Join-Path ./reports $report.Metadata.RunId
$manifest = Get-Content -LiteralPath (Join-Path $folder 'SHA256SUMS.txt') -ErrorAction Stop
foreach ($name in 'report.json', 'findings.csv') {
    $hash = Get-FileHash -LiteralPath (Join-Path $folder $name) -Algorithm SHA256 -ErrorAction Stop
    if ($manifest -cnotcontains "$($hash.Hash)  $name") { throw 'Report checksum mismatch.' }
}
```

**Analyst action.** Start with the highest-risk identities and investigate each finding separately. Confirm current grants with directory and application owners, resolve uncertain employment records with HR and escalate unexplained privileged access to security. Obtain approval before changing access. Verify the outcome against fresh exports and compare stable IDs across runs.

The [report tests](../../tests/New-IdentitySecurityReport.Tests.ps1) use isolated synthetic fixtures to check one reconciliation per run, stable IDs, risk totals, export types, spreadsheet safety and failures such as changed policies or an interrupted detector.
