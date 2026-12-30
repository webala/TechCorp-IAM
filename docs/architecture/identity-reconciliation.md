# Identity reconciliation

Does each active employee hold the groups approved for their business role? The reconciliation engine answers this question from four local inputs. It returns one result per HR employee, preserves unmatched directory memberships for investigation and makes no access changes.

**A missing role mapping and a role with zero approved groups have different security consequences.** The first leaves compliance unknown. The second makes every observed group an excess entitlement.

## Identity data model

The lab assumes the following ownership boundaries. The scripts read local files and cannot verify who approved or produced them.

| Source | Assumed owner | What the engine trusts |
| --- | --- | --- |
| [employees.csv](../../data/employees.csv) | HR | Authoritative employee population, employment status and assigned business role |
| [role-mappings.json](../../data/role-mappings.json) | Business and application owners, maintained by IAM | Approved directory groups for each role |
| [group-catalog.json](../../data/group-catalog.json) | Directory services and group owners | Unique group names, IDs and lifecycle status |
| [memberships.csv](../../data/memberships.csv) | Directory administrators | Observed group assignments at export time |

`EmployeeId` links HR records to directory memberships. The model assumes each employee has one stable, non-recycled ID across both sources. Names can collide or change, and email addresses can be reassigned. Neither is used for matching.

Each HR record has one `JobRole`. The role mapping defines **expected access** for an active employee. For example, `FinanceManager` requires both `SG-Finance-Managers` and `SG-Finance-Officers`. **Actual access** consists of the groups observed for that employee ID. Department and display name do not determine entitlements.

## Architecture

```mermaid
flowchart TD
    HR[HR employees] --> CSV{"CSV headers, records and fields valid?"}
    Directory[Directory memberships] --> CSV
    CSV -->|No| Stop[Stop processing]
    CSV -->|Yes| Policy{"Catalogue and role mappings valid, all mapped groups active?"}
    Catalogue[Group catalogue] --> Policy
    Mappings[Role mapping policy] --> Policy
    Policy -->|No| Stop
    Policy -->|Yes| Index[Build role and membership indexes]
    Index --> Observe["Keep every grant and flag names absent from the catalogue"]
    Catalogue --> Observe
    Observe --> Correlate[Match each HR employee by ID]
    Correlate --> Check{Active with a mapped role?}
    Check -->|Yes| Compare[Compare expected and actual groups]
    Check -->|No| Skip[Retain actual groups and record reason]
    Compare --> Results[Employee results]
    Skip --> Results
    Correlate -->|After processing all HR IDs| Left[Remaining directory-only IDs]
    Results -->|Unknown compliance| Review[Identity exception detection]
    Left --> Review
    Privilege[Privileged group policy] --> Validate{"All privileged references valid and active?"}
    Catalogue --> Validate
    Validate -->|No| Stop
    Validate -->|Yes| Review
```

The diagram shows data flow. When an analyst runs [Find-IdentityExceptions.ps1](../../scripts/Find-IdentityExceptions.ps1) directly, it runs the comparison once and uses the returned `-GroupIndex` reference to validate the privileged policy. The [security report](security-reporting.md#policy-integrity-and-correctness) checks all three policies and their group references before invoking the comparison once. It retains the reference results and builds a separate set of records for each detector.

## Data ingestion and validation

[Import-IdentityData.ps1](../../scripts/Import-IdentityData.ps1) reads UTF-8 files from the project's data directory or accepts the report's captured contents through `-SourceText`. Both paths use the same CSV parser. The importer returns one object with `Employees` and `Memberships` arrays, a `RoleMappings` dictionary and a read-only `GroupIndex` mapping display names to statuses. A one-row CSV still produces an array. In report mode, `-ReportCounts` supplies the reviewed row totals. The importer also returns the validated privilege set and SoD rules to the report. The comparison’s `-Snapshot` parameter is reserved for the trusted in-process projection. Its type name identifies the expected data shape and cannot authenticate a caller.

| Input | Validation rules |
| --- | --- |
| Both CSVs | Each expected header must appear exactly once, in any order. Header matching ignores case. Extra columns are rejected. At least one data record is required. Each record must match the header width and supply a non-blank value for every required field. |
| Employees | Required fields are `EmployeeId`, `DisplayName`, `Department`, `JobRole` and `Status`. Duplicate employee IDs after trimming and case-insensitive matching stop the import. |
| Memberships | Each row requires `EmployeeId` and `GroupName`. Multiple rows per employee are valid. |
| Role mappings | The file must parse as a non-empty JSON object. Each non-blank role name must be unique after trimming and case-insensitive matching. Each value must be an array of non-blank group name strings. Every name, including those in unused roles, must resolve to one active [catalogue entry](group-catalog.md#policy-group-references). |

By default, an empty group array also stops the import. The comparison engine passes `-AllowEmptyRoleGroups` to accept an explicit `[]` for a recognised role. The switch leaves the other checks in place.

A blank status fails validation. A populated but unrecognised status reaches the comparison engine for investigation. Unknown roles, unmatched membership IDs and observed grants to unknown or retired groups also survive import. This keeps evidence available when the sources disagree.

### Why record width matters

This malformed synthetic membership record keeps the row count unchanged.

```csv
EmployeeId,GroupName
"EMP006","SG-Finance-Officers","SG-IT-Admins"
```

The previous CSV conversion silently discarded the third field. Losing the administrator group hid both excess access and a separation of duties violation. The importer now uses .NET `TextFieldParser` to read each logical record and checks its field count before building an identity object. The extra field stops the import and prevents report publication. Quoted fields can still contain commas, doubled quotes and embedded line breaks. For example, `"Sample, Employee"` counts as one field.

When a record fails validation, ask the source owner to check the export schema and regenerate the file. Dropping the extra field by hand could erase evidence of privileged access.

### Why role names must be unique

Converting a JSON object directly to a dictionary can discard an earlier definition of the same role. The importer checks each decoded JSON property name before adding it to the role mapping. It rejects a repeated `Reader` key, its escaped equivalent `"Read\u0065r"` and a second spelling such as `" reader "`. A matching policy fingerprint still permits an ambiguous file to reach the parser. Ask the policy owner to confirm which groups belong to the role before approving a corrected file.

## Reconciliation engine

[Compare-IdentityAccess.ps1](../../scripts/Compare-IdentityAccess.ps1) uses the following sequence.

1. **Index once.** Build two dictionaries keyed by role name and employee ID. Each value is a `HashSet[string]` of distinct groups. Repeated memberships collapse into a single entitlement. A third dictionary stores lists of unknown names only for IDs with such grants.
2. **Normalise and correlate.** Trim surrounding whitespace and use `OrdinalIgnoreCase` for IDs, roles, groups and statuses. Reject role names that collide after normalisation. Look up each HR employee's actual groups, using an empty set if the ID has no membership rows. Remove the matched key from the in-memory membership index even if comparison will be skipped.
3. **Check status before role.** Terminated employees receive `PENDING_TERMINATION_REVIEW`. Any status other than `Active` or `Terminated` yields `INVALID_STATUS`. Active employees without a matching role receive `UNKNOWN_ROLE`.
4. **Compare eligible employees.** Compute the following sets for active employees with recognised roles. The engine copies the sets before calling `ExceptWith` or `IntersectWith` because these operations change their receiver. This preserves the role policy for the next employee.
5. **Collect unmatched IDs.** After processing HR, the remaining membership entries contain only directory-only identities. Callers can capture their `EmployeeId`, `ActualGroups` and `UnknownObservedGroups` through the optional `-DirectoryOnly` reference.

| Calculation | Output | Interpretation |
| --- | --- | --- |
| Expected − Actual | `MissingGroups` | Approved groups absent from the directory export |
| Actual − Expected | `ExcessGroups` | Observed groups outside the role mapping |
| Expected ∩ Actual | `MatchedGroups` | Approved groups observed in the directory |

### Reading a result

Each employee result includes `EmployeeId`, `JobRole`, `EmploymentStatus`, `ExpectedGroups`, `ActualGroups`, `UnknownObservedGroups`, the three calculated sets, a `Findings` array and `IsCompliant`.

| `IsCompliant` | Meaning | Findings |
| --- | --- | --- |
| `$true` | Both differences are empty, including when both input sets are empty | `COMPLIANT` |
| `$false` | At least one difference is non-empty | `MISSING_ACCESS`, `EXCESS_ACCESS` or both |
| `$null` | Comparison was skipped | `PENDING_TERMINATION_REVIEW`, `INVALID_STATUS` or `UNKNOWN_ROLE` |

When comparison is skipped, `ExpectedGroups` and all three calculated sets are `$null`. `ActualGroups` remains an array. Use `$null -eq $_.IsCompliant` in a PowerShell filter because `-not $_.IsCompliant` also selects non-compliant employees.

### Unknown observed groups

An unknown policy name stops validation. An unknown directory name stays in `ActualGroups` and also appears in `UnknownObservedGroups`. This string array is empty when every observed name appears in the catalogue. Repeated names collapse after trimming and ordinal case-insensitive comparison, keeping the first observed spelling. A retired group is known but cannot be approved.

For an active employee with a mapped role, every unknown grant belongs in `ExcessGroups`. It cannot appear in `ExpectedGroups` or `MatchedGroups`, and `IsCompliant` is `$false`. When comparison is skipped, compliance stays `$null`. Directory-only identities retain both evidence arrays for investigation.

In the [synthetic tests](../../tests/pester/regression/UnknownObservedGroups.Tests.ps1), `E1` has the `Reader` role and holds `Read` and `SG-Unlisted`. Only `Read` matches. The report includes `SG-Unlisted` in one High `EXCESS_ACCESS` finding. Analysts should ask the directory owner to verify the grant and catalogue freshness and obtain access owner approval before any change.

## Synthetic results

Run from the repository root in PowerShell 7.4 or later.

```powershell
$directoryOnly = $null
$results = @(./scripts/Compare-IdentityAccess.ps1 -DirectoryOnly ([ref]$directoryOnly))
$results | Select-Object EmployeeId, Findings, IsCompliant, MissingGroups, ExcessGroups, UnknownObservedGroups
$directoryOnly
```

The lab returns eight HR results. Six employees are eligible for comparison and two require separate review.

| Employee | Finding | Evidence and interpretation |
| --- | --- | --- |
| EMP001 | `EXCESS_ACCESS` | The finance officer holds the expected `SG-Finance-Officers` plus `SG-Procurement-Officers`. Review the extra purchasing access. |
| EMP002 | `COMPLIANT` | The only expected and observed group is `SG-Procurement-Officers`. |
| EMP003 | `MISSING_ACCESS` | The finance manager already holds `SG-Finance-Managers`. The missing group is `SG-Finance-Officers`. |
| EMP004 | `PENDING_TERMINATION_REVIEW` | A terminated employee retains `SG-IT-Admins`. Escalate for offboarding review. |
| EMP005 | `COMPLIANT` | The only expected and observed group is `SG-Auditors`. |
| EMP006 | `EXCESS_ACCESS` | The finance officer also holds `SG-IT-Admins`. Review the administrative grant. |
| EMP007 | `MISSING_ACCESS` | No memberships were observed. The approved role requires `SG-Procurement-Officers`. |
| EMP008 | `UNKNOWN_ROLE` | No groups were observed and `FinanceIntern` has no mapping. Compliance remains unknown pending policy clarification. |

**EMP009** appears only in `$directoryOnly` with `SG-Finance-Officers`. Verify the HR export and account owner before considering suspension. See [Identity exceptions](identity-exceptions.md) for the investigation process.

### How to interpret overlapping findings

For EMP001, reconciliation identifies `SG-Procurement-Officers` as the extra group. The [access conflict detector](access-conflicts.md) independently flags the combination of procurement and finance access under [SOD-001](sod-rules.md). Even if a role owner added procurement to the approved mapping, the observed pair would still violate SOD-001. The analyst should review both the role design and the assignment.

## Limitations and security considerations

- **Snapshot completeness.** Eight valid records would still pass if yesterday's HR export contained 150,000 employees. A partial HR export can inflate directory-only findings. A partial membership export can invent missing access and hide excessive grants. The importer does not check freshness, source totals, or changes against a trusted baseline. Verify these independently before acting.
- **Policy integrity.** A unique, syntactically valid mapping can still grant too much access. Protect source files from unauthorised edits, review policy changes with the business owner and verify their provenance.
- **Access coverage.** A directory-only account with zero memberships leaves no row in this export. The engine does not expand nested groups or inspect direct application grants, account sign-in state or active sessions.
- **Scale.** Dictionary lookups avoid rescanning every membership for every employee. Expected processing time grows with input rows and the group sets compared per employee. Import still loads the snapshots into memory. Large exports and employees with many groups increase memory use, especially if the caller collects every result.
- **Human review.** Stale data can prompt both unnecessary revocations and unsafe grants. Confirm discrepancies with the relevant owners and obtain approval before changing access. Restrict access to reports because employee IDs and group assignments expose sensitive information.

The [ingestion tests](../../tests/pester/integration/Import-IdentityData.Tests.ps1) check the input contract. The [comparison tests](../../tests/pester/integration/Compare-IdentityAccess.Tests.ps1) cover simultaneous missing and excess access, duplicate memberships, invalid statuses, unknown roles, empty mappings and directory-only identities. The [report regressions](../../tests/pester/regression/SecurityRegressions.Tests.ps1) verify that invalid evidence stops publication.
