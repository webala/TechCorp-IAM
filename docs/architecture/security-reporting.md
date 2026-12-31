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
    S["Capture all eight files and hash their bytes"] --> V{"Baseline valid and five policy hashes approved?"}
    V -->|No| Stop["Stop without publishing a report"]
    V -->|Yes| T{"Identity inputs valid and row totals match?"}
    T -->|No| Stop
    T -->|Yes| Cat{"Captured catalogue parses and passes validation?"}
    Cat -->|No| Stop
    Cat -->|Yes| P{"Role, privilege and SoD structures valid?"}
    P -->|No| Stop
    P -->|Yes| A{"Every policy reference resolves to one active group?"}
    A -->|No| Stop
    A -->|Yes| B{"Valid requirements, complete rules and consistent validator evidence?"}
    B -->|No| Stop
    B -->|Yes| R["Reconcile once and retain directory-only identities"]
    R --> Evidence{"Unknown grants retained under the right IDs and excluded from approved access?"}
    Evidence -->|No| Stop
    Evidence -->|Yes| Ref[("Report-owned reconciliation results, policies and hashes")]
    Ref --> E["Copy review records and directory-only IDs with privilege policy"]
    E --> Ex{"Exception detection complete and privilege set correct?"}
    Ex -->|No| Stop
    Ex -->|Yes| C["Build fresh SoD input from the reference"]
    Ref -->|All IDs, observed groups and SoD policy| C
    C --> G{"Conflict scan complete?"}
    G -->|No| Stop
    G -->|Yes| D{"Detector evidence agrees with snapshot and policy?"}
    Ref -->|Original evidence and access drift| D
    D -->|No| Stop
    D -->|Yes| F{"Normalised finding IDs unique?"}
    F -->|No| Stop
    F -->|Yes| H["Summarise findings, compliance and highest risk"]
    Ref -->|Original compliance decisions| H
    H --> U{"All eight source hashes unchanged?"}
    U -->|No| Stop
    U -->|Yes| O["Optionally export files and return report"]
```

### Policy integrity and correctness

**Integrity.** The report captures eight files for processing. It compares five SHA-256 fingerprints against `PolicySha256` and checks the two CSV row counts against the baseline. Before publication it rechecks all eight files against their captured hashes, including `employees.csv`, `memberships.csv` and `report-baseline.json`. An assessment never updates the baseline.

**Correctness.** After the integrity checks, the importer parses the captured catalogue once. The [shared policy validators](../../scripts/GroupPolicy.ps1) check the structure of all three policies, then resolve every group name against the read-only catalogue index. Standalone runs and reports both reject malformed UTF-8 in policy files. Substituting a replacement character could accidentally match a different group. An approved SoD rule can still contain an unsupported `Enabled` field or name a retired group. Either error stops the assessment before reconciliation or detector calls. The [policy order tests](../../tests/pester/regression/ReportPolicyOrder.Tests.ps1) exercise this boundary with synthetic inputs.

**Completeness.** The report validates the captured [business decisions](sod-coverage-matrix.md) against the same catalogue and role mappings. It calls the [completeness validator](../../scripts/Test-SoDPolicyCompleteness.ps1) once with a separate projection of scoped IDs, decisions and rule evidence. No HR records, memberships, raw catalogue or hashes are passed. Before the call, the report independently checks that each prohibition matches a rule and its severity. Unique decisions must cover all pairs and the rule count must equal the number of prohibitions. A missing, pending, contradictory or out-of-scope pair blocks reconciliation.

Exactly one result must contain a true Boolean verdict, consistent integer counts, zero findings and an empty findings array. Extra fields, missing results or contradictory evidence stop the report. `Metadata.SoDCompleteness` records the verified counts and verdict. The three identity controls in `ControlsExecuted` run only after this prerequisite passes.

The [reconciliation engine](identity-reconciliation.md) receives validated employee records, memberships, role mappings and the read-only group index. It builds the membership index once. The reporting engine keeps the result as its reference for access drift, validation, compliance totals and report generation. It supplies each detector with a projection, a new set of records containing only the fields that detector uses.

Each unresolved or directory-only identity must have exactly one final exception. The exception detector also returns the validated privileged group set. The conflict detector signals completion even when it finds no violations. The engine checks source fingerprints again before accepting the report. A baseline mismatch, failed control, duplicate finding ID or inconsistent snapshot invalidates the run. Never interpret a failed run as zero findings or carry forward yesterday's compliance rate.

### Detector inputs and ownership

The two detector snapshots come from the same reconciliation. Each detector validates its own captured policy with the shared validators and the read-only index. Neither reopens the catalogue. Both contain `GroupIndex`, a read-only map of display names to lifecycle states built once from the captured [catalogue](group-catalog.md#policy-group-references). The detectors receive no catalogue owner or ID fields. `New-ExceptionDetectorInput` and `New-ConflictDetectorInput` each create separate employee and directory-only collections. The report builds the conflict input directly from its reference after exception detection succeeds. An edit to an exception record cannot change the conflict detector's view.

| Consumer | Employee records | Directory-only records | Policy |
| --- | --- | --- | --- |
| [Exception detector](identity-exceptions.md) | Only unresolved employees. Each has `EmployeeId`, `ActualGroups`, `EmploymentStatus`, `Findings` and a null `IsCompliant` marker for the detector's review filter. | `EmployeeId` and `ActualGroups` | `PrivilegedPolicy` |
| [Conflict detector](access-conflicts.md) | Every employee, including skipped comparisons. Each has `EmployeeId` and `ActualGroups`. | `EmployeeId` and `ActualGroups` | `ConflictPolicy` |

Neither detector receives the source fingerprint map, expected groups, missing or excess groups, or completed compliance decisions. A detector can add a property to its own record, but the report still calculates compliance from the original records.

**Why the depth of the copy matters.** A shallow copy of the employee array would leave each employee object shared. Even a new employee object would still expose the original memberships if it reused `ActualGroups`. The report creates new records and copies each included mutable array, including the exception reasons in `Findings`. An array clone copies its elements by reference. That is sufficient here because those elements are immutable strings, as are the policy texts. If a future field contains mutable objects, copy their required fields too or leave the field out.

The extra work grows linearly with the identities examined and the membership entries copied. The exception projection limits copying to identities needing review. The SoD projection still covers every identity. Neither requires another import or reconciliation. Large group populations can still increase memory use.

### Evidence checks before publication

Before reconciliation, the report records unknown grants by employee ID from the captured directory rows. Before either detector runs, the report checks those grants against [reconciliation results](identity-reconciliation.md#unknown-observed-groups). A dropped grant, reassignment to another identity or false approval stops publication. An unknown name alone remains valid evidence.

A control can finish successfully and still supply contradictory evidence. Before reconciliation, the report retains its own lookup of validated SoD rules and privileged groups. Every referenced name is checked against the group index, even for groups with no observed memberships. It checks the privilege list returned by the exception detector against that independent set. The report then indexes the existing reconciliation results by employee ID to verify findings without running reconciliation again.

| Evidence | What must agree |
| --- | --- |
| Termination | The employee must be pending termination review. `TERMINATED_NO_GROUP_ACCESS` requires zero observed groups. `TERMINATED_WITH_ACCESS` requires at least one. |
| Directory-only identity | Only an ID absent from HR and present in the directory-only results can receive `ORPHANED_IDENTITY`. |
| HR data quality | `UNKNOWN_ROLE` and `INVALID_STATUS` must match the reason the engine skipped the employee. |
| Exception risk | Employment status and observed groups must match the snapshot. Privileged groups must match the policy's intersection with those memberships. Severity and the investigation flag must agree with the classification. |
| SoD violation | The rule ID must identify a configured rule with the reported severity. Both groups must be non-blank strings, distinct after normalisation, observed on the same identity and equal to the rule's pair. |

For example, `EMP004` retains `SG-IT-Admins`. If a detector labels this employee as having no group access, accepting its Informational rating could hide a Critical exposure. Likewise, a pair of blank or null values has length two but cannot establish a conflict. Either contradiction stops the run. No partial findings or successful report are returned.

The exception detector copies the observed group array into each result. Changing an element in that result therefore leaves the original group evidence intact. For accepted findings, the report uses the snapshot's group names for exceptions and the policy's pair in its configured order for SoD violations.

In the [isolation tests](../testing/test-strategy.md#detector-input-isolation), clearing the memberships of `EMP004` before classification produces a false no-access finding. The engine rejects it against the original administrator membership and publishes nothing. A change to a detector's private array after it produced correct evidence can leave the report valid. The deciding factor is whether the submitted evidence agrees with the reference.

The controls address [accidental changes through detector inputs](../security/threat-model.md#thr-001). Both scripts still run in the same PowerShell process. Deliberately hostile code would require a stronger execution boundary. A detector that reports successful completion but [silently skips a matching pair](../security/risk-register.md#risk-002) can still understate risk. The [full-scan comparison test](../../tests/pester/integration/Find-AccessConflicts.Tests.ps1) checks for this on synthetic inputs.

If this check fails, preserve the source snapshots and policy revision for authorised review. Compare the detector output with the affected identity and rule in an isolated environment. Correct the source or component responsible and rerun the full assessment before using its metrics. The report performs no remediation.

### Baseline and ownership

The [report baseline](../../data/report-baseline.json) records `EmployeeCount` and `MembershipCount` as source row counts before group deduplication. The lab expects eight HR records and nine membership rows. Its `PolicySha256` entries cover the exact bytes of the [group catalogue](../../data/group-catalog.json), [role mappings](../../data/role-mappings.json), [privileged groups](../../data/privileged-groups.json), [SoD rules](../../data/sod-rules.json) and [SoD requirements](../../data/sod-requirements.json).

To review a baseline change, follow these steps.

1. Ask HR and directory owners to confirm the export scope, effective time and independent source totals. Investigate missing pages, filters and unusual differences before accepting a new total.
2. Have the business and security owners review changes to approved groups, privileged classifications and conflicting pairs. Compare the proposed files with the approved revisions. A formatting or line-ending change also changes the file hash.
3. Calculate SHA-256 hashes of the approved files and submit the new counts and fingerprints through a reviewed pull request. Rerun the report after approval. Never regenerate the baseline automatically from a rejected export.

The baseline reader requires exactly these two counts and the five named policy fingerprints under `PolicySha256`. It rejects repeated or unexpected fields. The following read-only check displays candidate fingerprints for comparison with the approved revision.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @(
    './data/group-catalog.json'
    './data/role-mappings.json'
    './data/privileged-groups.json'
    './data/sod-rules.json'
    './data/sod-requirements.json'
) | Select-Object Path, Hash
```

Matching totals cannot detect an equally sized set of substituted records or a stale export. Stable file hashes during the run cannot establish that HR and the directory exported at the same time. Someone who can replace both a policy and its expected fingerprint can make an unauthorised change pass the integrity check. [RISK-007](../security/risk-register.md#risk-007) remains open. Protect the approval reference independently of the working files.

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

Unknown observed groups remain in `AffectedGroups` on the existing excess access or identity exception finding. The report recommends investigation without counting the same grant twice or assigning a new severity.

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

The run directory is `reports/<RunId>/`. Each `Metadata` object records a unique `RunId`, UTC timestamp `GeneratedAtUtc`, `SchemaVersion` of `1.0.0` and `ExecutionStatus` of `Success`. The assessment time in `DurationMs` excludes file export. `ControlsExecuted` lists successful controls. `DataSources` and `SourceSha256` record the names and fingerprints of all eight inputs, including the baseline. A terminating error returns no successful report.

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

The [report tests](../../tests/pester/integration/New-IdentitySecurityReport.Tests.ps1) and [export tests](../../tests/pester/integration/Export-IdentityReport.Tests.ps1) cover reconciliation reuse, stable IDs, risk totals, export formats and spreadsheet safety. The [security regressions](../../tests/pester/regression/SecurityRegressions.Tests.ps1) check that invalid inputs and contradictory detector output stop publication.
