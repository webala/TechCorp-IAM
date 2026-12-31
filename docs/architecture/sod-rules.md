# Separation of duties rules

The [SoD policy](../../data/sod-rules.json) defines pairs of directory groups that one identity should never hold together. Each rule separates two responsibilities that need independent oversight. The [access conflict detector](access-conflicts.md) checks observed memberships and returns one `SOD_VIOLATION` per matching rule.

The lab assumes business process owners identify incompatible duties, security reviewers assess their impact and IAM maintainers map those duties to directory groups. The script cannot verify those approvals or determine what a group actually permits.

## Rule catalogue

The [SoD coverage matrix](sod-coverage-matrix.md) records decisions for all ten pairs, including the permitted Finance Officer and Finance Manager combination. The [access control matrix](access-control-matrix.md) describes the underlying responsibilities. The rationale below explains the risk behind each configured pair.

| Rule ID | Group A | Group B | Severity | Risk |
| --- | --- | --- | --- | --- |
| `SOD-001` | `SG-Procurement-Officers` | `SG-Finance-Officers` | High | The person creating a purchase order could also approve its payment. |
| `SOD-002` | `SG-Finance-Officers` | `SG-IT-Admins` | Critical | A payment approver could also administer the accounts and roles used in the approval process. |
| `SOD-003` | `SG-Auditors` | `SG-IT-Admins` | Critical | An administrator could review their own system changes, compromising independent oversight. |
| `SOD-004` | `SG-Procurement-Officers` | `SG-Finance-Managers` | Critical | The person initiating a purchase could also approve high-value payments. |
| `SOD-005` | `SG-Auditors` | `SG-Finance-Officers` | High | An auditor could review payments they approved. |
| `SOD-006` | `SG-Finance-Managers` | `SG-IT-Admins` | Critical | A high-value approver could alter the underlying access controls. |
| `SOD-007` | `SG-Finance-Managers` | `SG-Auditors` | Critical | An auditor could review their own high-value approvals. |
| `SOD-008` | `SG-Procurement-Officers` | `SG-Auditors` | High | A creator could conceal problems in their own order during review. |
| `SOD-009` | `SG-Procurement-Officers` | `SG-IT-Admins` | Critical | An order creator could weaken infrastructure controls. |

Severity comes directly from the rule. For example, `SOD-004` is Critical even though neither group is in the lab's [privileged group list](../../data/privileged-groups.json). That list serves [identity exception detection](identity-exceptions.md) separately.

## Policy format

The UTF-8 file contains a non-empty JSON array of rule objects. This excerpt shows the first rule.

```json
[
  {
    "RuleId": "SOD-001",
    "Name": "Procurement and payment approval conflict",
    "ConflictingGroups": [
      "SG-Procurement-Officers",
      "SG-Finance-Officers"
    ],
    "Severity": "High",
    "Description": "An employee must not hold both procurement and payment approval privileges."
  }
]
```

| Required property | Accepted value |
| --- | --- |
| `RuleId` | Unique, non-blank string. The catalogue uses the `SOD-001` numbering convention. |
| `Name` | Non-blank string naming the conflict. |
| `ConflictingGroups` | Array of exactly two distinct, non-blank group name strings. Each name must resolve to one active [catalogue entry](group-catalog.md#policy-group-references). Each unordered pair must be unique across the policy. |
| `Severity` | One of `Critical`, `High`, `Medium`, `Low` or `Informational`. |
| `Description` | Non-blank string explaining which duties must remain separate. |

Each rule must contain exactly the five properties listed above. `Get-ConflictRuleFields` in [GroupPolicy.ps1](../../scripts/GroupPolicy.ps1) compares decoded names using `OrdinalIgnoreCase` without trimming whitespace. `RuleId` and `ruleid` in one rule count as duplicates. An extra field such as `"Enabled": false` or a misspelled property invalidates the entire policy. There is no switch to disable an individual rule.

## Validation and failure behaviour

```mermaid
flowchart TD
    File["Read sod-rules.json"] --> Parse{"Readable, valid JSON and non-empty array?"}
    Parse -->|No| Fail["Stop before emitting findings"]
    Parse -->|Yes| Keys{"Exactly five allowed properties, each present once?"}
    Keys -->|No| Fail
    Keys -->|Yes| Fields{"Valid values and two distinct groups?"}
    Fields -->|No| Fail
    Fields -->|Yes| Active{"Both names resolve to active catalogue entries?"}
    Active -->|No| Fail
    Active -->|Yes| Unique{"Unique rule IDs and unordered pairs?"}
    Unique -->|No| Fail
    Unique -->|Yes| Mode{"Full security report?"}
    Mode -->|Yes| Complete{"All business decisions resolved and implemented?"}
    Complete -->|No| Fail
    Complete -->|Yes| Index["Index rules by group and evaluate memberships"]
    Mode -->|Standalone detector| Index
```

The [shared policy validators](../../scripts/GroupPolicy.ps1) check every rule. The report also checks business completeness before reconciliation. The [standalone detector](../../scripts/Find-AccessConflicts.ps1) validates configured rules and their references. Run the [completeness validator](../../scripts/Test-SoDPolicyCompleteness.ps1) separately to detect missing rules. A missing file, invalid JSON, a trailing comma or a single invalid rule stops the run. Treat an error as a failed assessment, even if the report contains zero rows.

[Security reporting](security-reporting.md) applies the same allowlist when indexing the captured rules. The [regression tests](../../tests/pester/regression/SoDProperties.Tests.ps1) check that even a matching baseline cannot authorise an unsupported property. Ask the policy owner to confirm the intended control before correcting the rule and reviewing the baseline.

The validator trims surrounding whitespace from IDs, group names and severity values and compares them using `OrdinalIgnoreCase`. It uses a set to detect duplicate IDs and orders the two group names for the pair lookup. A second rule listing `SG-Finance-Officers` followed by `SG-Procurement-Officers` would duplicate `SOD-001`, even with a different ID or severity. Findings preserve the configured group order.

## Reviewing a policy change

1. Confirm the two duties and their current group names with the process and directory owners. Unknown names stop validation. A valid name for the wrong group can still hide a conflict.
2. Propose the change on a branch. Document the business risk, severity decision and expected impact. Retain stable rule IDs so reviewers can trace historical findings.
3. Check the [detector tests](../../tests/Find-AccessConflicts.Tests.ps1) and run the detector against the proposed policy with synthetic data. The tests use their own fixtures. For each changed pair, check that either group alone produces no match for that rule and both together produce exactly one.
4. Review added and disappeared findings with the policy owners before approving the pull request. Review the requirements independently of the implementation so that an omission in both files is caught. Restrict who can edit the file and review removals and severity reductions carefully.

The current synthetic snapshot produces `SOD-001` for `EMP001` and `SOD-002` for `EMP006`. Each finding requires investigation. Confirm the grants and seek access owner approval before changing entitlements. The detector performs no remediation.

These are static, two-group rules. They cannot establish who approved a particular transaction or detect a conflict that exists only when three groups are held together. A transaction-level control would need evidence such as the purchase order creator and payment approver.
