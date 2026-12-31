# Access conflict detection

[Find-AccessConflicts.ps1](../../scripts/Find-AccessConflicts.ps1) checks whether an identity holds both groups in a prohibited pair. This is a **static separation of duties (SoD)** check. A role can grant exactly the groups an employee holds and still combine duties that should remain separate.

The detector reports one `SOD_VIOLATION` per identity and violated rule. It runs read-only and makes no access changes.

## Inputs and scope

| Input | Assumed owner | How the detector uses it |
| --- | --- | --- |
| [sod-rules.json](../../data/sod-rules.json) | Business process owners and IAM | Defines prohibited pairs and the severity of each violation. See the [SoD rules reference](sod-rules.md). |
| [Group catalogue](group-catalog.md#policy-group-references) | Directory services and group owners | Resolves both names in every rule to distinct active groups. |
| [Directory memberships](../../data/memberships.csv) | Directory administrators | Supplies observed groups for each employee ID. Both groups must appear for the same ID. |
| [HR records](../../data/employees.csv) and [role mappings](../../data/role-mappings.json) | HR and business role owners | Required by the [reconciliation engine](identity-reconciliation.md). Expected groups alone cannot trigger a violation. |

The report checks [business coverage](sod-coverage-matrix.md) before reconciliation. In a standalone run, the detector checks only the configured rules against access. It calls [Compare-IdentityAccess.ps1](../../scripts/Compare-IdentityAccess.ps1) once. During [security reporting](security-reporting.md#detector-inputs-and-ownership), `-Snapshot` supplies the SoD policy, the read-only `GroupIndex` and each identity's ID and copied membership array. The detector skips the comparison call. Both paths check `ActualGroups` for compliant and non-compliant employees, unknown roles, invalid statuses, terminated employees and directory-only identities. A skipped role comparison still supplies evidence for SoD detection.

## How the detector evaluates a policy in a standalone run

```mermaid
flowchart TD
    C["Reconcile once and obtain the group index"] -->|Invalid inputs| Stop["Stop with an error"]
    C -->|Success| V{"Valid rules with two active groups per pair?"}
    P["Read all SoD rules"] --> V
    V -->|No| Stop
    V -->|Yes| I["Index each rule under both groups"]
    I -->|HR and directory-only results| G{"At least two observed groups?"}
    G -->|No| Skip["No finding for this identity"]
    G -->|Yes| R["Collect unique candidate rules"]
    R --> M{"Any complete pairs?"}
    M -->|No| Skip
    M -->|Yes| F["Emit one finding per matched rule in policy order"]
```

A missing, malformed or invalid policy stops the run before any findings are emitted. An identity import failure also stops processing. Treat a failed run as an incomplete assessment. A successful run with zero findings means no configured pair was observed in that snapshot.

### Reverse index and duplicate handling

1. **Index once.** A dictionary maps each group name to a list of positions in the validated policy. Each rule contributes two entries. The detector and reconciliation engine trim group names and use ordinal, case-insensitive matching.
2. **Select candidates.** For each identity with at least two groups, merge the matching lists into a `HashSet[int]`. A rule reached through both groups enters the set once.
3. **Verify both groups.** Check each candidate against a `HashSet[string]` of actual memberships. Sort only the matched positions to preserve policy order within that identity.

For example, EMP001 holds procurement and finance officer access. The procurement group points to SOD-001, SOD-004, SOD-008 and SOD-009. The finance group points to SOD-001, SOD-002 and SOD-005. The detector checks six distinct candidates. Only SOD-001 has both groups present, so it produces one finding.

The index uses space proportional to the number of rules. It saves work when an identity touches a small fraction of the policy. If groups appear in nearly every rule, the detector can still evaluate the entire policy and incur extra indexing overhead.

## Synthetic lab results

Run from the repository root in PowerShell 7.4 or later. Collecting the results in an array keeps the JSON shape consistent for zero, one or many findings.

```powershell
$conflicts = @(./scripts/Find-AccessConflicts.ps1)
ConvertTo-Json -InputObject $conflicts -Depth 3
```

| EmployeeId | RuleId | Severity | ConflictingGroups |
| --- | --- | --- | --- |
| `EMP001` | `SOD-001` | High | `SG-Procurement-Officers`, `SG-Finance-Officers` |
| `EMP006` | `SOD-002` | Critical | `SG-Finance-Officers`, `SG-IT-Admins` |

The first object in the result array shows the evidence an analyst receives.

```json
{
  "EmployeeId": "EMP001",
  "Finding": "SOD_VIOLATION",
  "RuleId": "SOD-001",
  "Severity": "High",
  "ConflictingGroups": [
    "SG-Procurement-Officers",
    "SG-Finance-Officers"
  ],
  "RequiresInvestigation": true,
  "RemediationPerformed": false
}
```

Every finding requires investigation. The group names follow policy spelling and order. Severity comes directly from the matched rule, independently of employment status and the [identity exception](identity-exceptions.md) severity model.

The [detector tests](../../tests/Find-AccessConflicts.Tests.ps1) cover invalid policies, all six identity categories and multiple simultaneous violations. A regression test compares the ordered employee and rule IDs against a full scan.

## Analyst review and limitations

1. **Confirm the evidence.** Verify ownership, export freshness and both current assignments. Check HR status and any related offboarding or orphan findings.
2. **Assess exposure.** For EMP001, ask the process owner whether the employee could initiate purchases and approve payments. For EMP006, prioritise security review of administrative changes and payment activity. The finding establishes group membership alone.
3. **Agree on a response.** Review the role design and assignment history with application owners. Obtain approval before an authorised operator changes access. Verify the result against a fresh export and rerun the detector.

This snapshot check cannot establish whether someone initiated and approved the same transaction. Dynamic separation of duties requires transaction context and controls in the application. The detector also cannot infer unexported nested memberships or direct application grants. A partial export, renamed group or unauthorised policy edit can hide a conflict. Restrict policy changes and limit finding visibility to authorised reviewers.
