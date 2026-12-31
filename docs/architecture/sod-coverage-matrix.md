# Separation of duties coverage matrix

A valid rule file can still omit a dangerous combination. The [business requirements](../../data/sod-requirements.json) specify which pairs must trigger a conflict. The [SoD rules](../../data/sod-rules.json) implement those decisions. The report compares them before reconciliation, even when nobody currently holds a particular grant.

## Business capabilities and scope

The five operational groups come from the [catalogue](group-catalog.md). These lab assumptions follow the [access control matrix](access-control-matrix.md). They need confirmation against real application permissions before use outside this exercise.

| Security group | Business capability | Protected asset | Potential misuse |
| --- | --- | --- | --- |
| PO · `GRP-001` · `SG-Procurement-Officers` | Create purchase orders | Procurement records | Fraudulent purchase requests |
| FO · `GRP-002` · `SG-Finance-Officers` | Approve eligible transactions | Financial transactions | Unauthorised approval |
| FM · `GRP-003` · `SG-Finance-Managers` | Authorise high-value payments | High-value disbursements | Release a fraudulent payment |
| AU · `GRP-004` · `SG-Auditors` | Review records, reports and audit logs | Independent assurance and audit evidence | Omit an exception from a review |
| IT · `GRP-005` · `SG-IT-Admins` | Manage accounts, approved role assignments and system configuration | Identity and infrastructure controls | Alter access or weaken evidence collection |

### Authority and evidence

No group may delete audit logs or independently certify its own activity. A legitimate permission to view a record does not establish independence.

| Group | Decisions and write access | Review and concealment risk | Access assignments |
| --- | --- | --- | --- |
| PO | Originate orders. Authority to edit existing orders is unresolved. | Could enter misleading details. Cannot approve payments or audit the order. | None |
| FO | Record an approval for an eligible payment up to the lab limit of $10,000. | Could approve an ineligible payment. Cannot alter the source order or audit trail. | None |
| FM | Record ordinary and high-value payment approvals and view financial reports. | Could authorise an improper release. Reviewing a financial report cannot independently clear that release. | None |
| AU | Inspect purchase and financial evidence and decide which exceptions to report. Cannot change source transactions. | Could omit an exception from the audit report. Another reviewer must assess the auditor's own work. | None |
| IT | Change accounts and configuration, including the procurement environment. | Could weaken future evidence collection or change an account used for approval. Requires independent review. | Implements HR-approved roles. Self-assignment is forbidden. |

**Explicit exclusions.** `SG-Finance-Directors` (`GRP-006`) is active. Finance has yet to define its application capabilities. Before mapping it to an operational role, define its powers, expand the scope and decide every new pair. `SG-Legacy-Finance` (`GRP-007`) is retired. Its ID and name remain reserved, and policy references fail validation. Neither exclusion approves a grant. Observed memberships remain available to reconciliation.

## Pair decisions

Five groups yield ten distinct unordered pairs. The named owners are accountable roles in the fictional lab. The procurement decisions assume audits include purchase evidence and IT administers the systems that enforce procurement controls.

| Decision | Meaning | Policy effect |
| --- | --- | --- |
| `Prohibited` | The combination creates an unacceptable conflict. | Exactly one matching rule at the approved severity. |
| `Permitted` | The owner explicitly accepts the combination. | No conflict rule or severity. This decision grants no access. |
| `PendingReview` | A business decision is outstanding. | No approved severity. Block publication until resolved. |

The [published policy test](../../tests/pester/integration/SoDPolicyCompleteness.Tests.ps1) checks all ten pairs and five singletons against the lab rules. For a pair check, give a synthetic identity exactly the two memberships and inspect its `SOD_VIOLATION` findings. Expect the stated rule once at the stated severity for each prohibited pair. Remove either grant and that hit must disappear. The named regression tests also exercise combinations with other grants.

| ID | Group A | Group B | Decision | Severity | Business rationale | Decision owner | Applicable rule ID | Verification method |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DEC-001 | PO | FO | Prohibited | High | The order creator could approve the related payment. | Finance | SOD-001 | RPT-074, verify SOD-001 |
| DEC-002 | PO | FM | Prohibited | Critical | The order creator could release a high-value payment. | Finance | SOD-004 | RPT-060 |
| DEC-003 | PO | AU | Prohibited | High | A creator could review their own purchase evidence and omit exceptions. | Internal Audit | SOD-008 | DEC-003 pair test |
| DEC-004 | PO | IT | Prohibited | Critical | An order creator could alter the system controls governing that order. | IT Operations | SOD-009 | DEC-004 pair test |
| DEC-005 | FO | FM | Permitted | — | Finance Managers need both approval tiers within their transaction limits. | Finance | — | RPT-057, zero hits |
| DEC-006 | FO | AU | Prohibited | High | An approver could audit their own financial transactions. | Internal Audit | SOD-005 | RPT-059, isolate SOD-005 |
| DEC-007 | FO | IT | Prohibited | Critical | An approver could influence the accounts or controls used for payment approval. | IT Operations | SOD-002 | RPT-074, verify SOD-002 |
| DEC-008 | FM | AU | Prohibited | Critical | A manager could suppress independent review of their own high-value approvals. | Internal Audit | SOD-007 | RPT-056 |
| DEC-009 | FM | IT | Prohibited | Critical | A high-value approver could also control the underlying environment and access assignments. | IT Operations | SOD-006 | RPT-055 |
| DEC-010 | AU | IT | Prohibited | Critical | An administrator could review their own changes and influence evidence collection. | Internal Audit | SOD-003 | Pair test with AU and IT only |

The [FinanceManager mapping](../../data/role-mappings.json) requires both finance groups. A missing FO grant is access drift. It cannot suppress a conflict involving observed FM membership.

## Requirements and completeness validation

[SoDRequirements.ps1](../../scripts/SoDRequirements.ps1) reads a UTF-8 JSON object with exactly `SchemaVersion` (string `1.0`), `ScopeGroupIds` and `Decisions`. The scope contains at least two distinct active catalogue IDs and must include every group referenced by any role mapping, even an unassigned role. Each decision contains nonblank strings for `DecisionId`, `GroupAId`, `GroupBId`, `Decision`, `BusinessRationale` and `DecisionOwner`. Only prohibitions require and allow `Severity`, using the [canonical rule levels](sod-rules.md#policy-format). Property names and enum values use exact spelling. Duplicate decoded keys, extra fields, repeated decision IDs, self-pairs and repeated or reversed pairs fail validation.

The validator trims IDs and uses ordinal case-insensitive lookup. It resolves rule display names to canonical active catalogue IDs and indexes unordered pairs. Rule IDs support investigation. Coverage depends on the pair and severity, so rule order and the order of names within a rule have no effect.

```mermaid
flowchart TD
    C["Validate catalogue, mapped roles and SoD rules"] --> V{"Valid requirements and scope?"}
    V -->|No| Stop["Reject assessment before reconciliation"]
    V -->|Yes| D["Enumerate each unordered scoped pair"]
    D --> M["Compare decisions and severity with implemented pairs"]
    M --> O["Check rules outside scope"]
    O --> R["Return verdict, counts and all discrepancies"]
    R --> G{"Report verifies one consistent complete result?"}
    G -->|No| Stop
    G -->|Yes| Run["Reconcile and check all observed memberships"]
```

Run [Test-SoDPolicyCompleteness.ps1](../../scripts/Test-SoDPolicyCompleteness.ps1) from the repository root to inspect policy content without reading employee or membership files.

```powershell
$coverage = ./scripts/Test-SoDPolicyCompleteness.ps1
$coverage | Select-Object IsComplete, ScopeCount, PairCount, DecisionCount, RequiredRuleCount, RuleCount, FindingCount
$coverage.Findings
```

The lab returns `IsComplete = True`, five groups, ten pairs, ten decisions, nine required rules, nine implemented rules and zero discrepancies. Invalid inputs throw. A structurally valid but incomplete policy returns `IsComplete = False` and all discrepancies with group IDs and any available decision, rule and severity evidence.

| Finding | Required review |
| --- | --- |
| `MISSING_REQUIRED_RULE` | Restore the prohibition after confirming its pair and severity. |
| `UNAPPROVED_RULE` | Resolve a rule that contradicts an explicit permission. |
| `SEVERITY_MISMATCH` | Review the unauthorised upgrade or downgrade. |
| `MISSING_POLICY_DECISION` | Obtain the owner's decision for the missing pair. |
| `PENDING_POLICY_DECISION` | Resolve the outstanding decision before assessment. |
| `OUT_OF_SCOPE_RULE` | Confirm scope and capabilities before adding the pair or removing the rule. |

All six block [report publication](security-reporting.md#policy-integrity-and-correctness). The report also checks fingerprints. The standalone check cannot establish approval history. Neither command changes entitlements or repairs policy.

## Investigation and limitations

The [completeness tests](../../tests/pester/integration/SoDPolicyCompleteness.Tests.ps1) check the policy contract. The [report tests](../../tests/pester/regression/SoDReporting.Tests.ps1) verify actual grants. FM + FO + IT yields SOD-006 and SOD-002, both Critical. FM + FO + AU yields SOD-007 Critical and SOD-005 High. The permitted pair suppresses neither conflict. RPT-061 through RPT-064 cover termination, directory-only identities, unknown roles and missing FO access.

For a violation, verify both grants, investigate assignment and transaction history, and obtain access owner approval before remediation. For a coverage failure, have the decision owner resolve the discrepancy and review policy and baseline changes separately. Static pairs cannot prove who approved a transaction, whether an audit was independent or whether effective permissions match these assumptions. A party able to replace requirements, rules and baseline together could undermine the control. [RISK-007](../security/risk-register.md#risk-007) remains open.
