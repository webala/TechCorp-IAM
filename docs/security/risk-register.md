# TechCorp IAM risk register

**Assessment basis** · Local reporting pipeline with detector input isolation · Synthetic lab · Proposed for owner review

The [threat model](threat-model.md) describes what can go wrong at each boundary. This register estimates the business consequences of relying on the assessment. No risk acceptance, production deployment or owner appointment is implied.

**Current exposure.** Of 15 open risks, nine are High and six are Moderate. [RISK-001](#risk-001) is mitigated and awaits owner review. Four [resolved defects](#previously-resolved-security-findings) are tracked separately. The highest current scores are both 15 out of 25.

1. **[Finance Manager conflict coverage](#risk-003).** Ask Finance and Audit to decide whether a manager may also hold IT administration or audit access. A complete scan can still miss a prohibited combination if the policy never names it.
2. **[Baseline modification](#risk-007).** Establish who can change both a policy and its expected hash. If one person can replace both, a successful comparison cannot demonstrate independent approval.

Before relying on a clean report, also confirm the [export batch](#risk-006) and compare the [complete expected conflict set](#risk-002) with the reported results.

## Scoring methodology

**Risk = likelihood × impact.** Estimate occurrence over one year of recurring assessments using the consequences of a comparable business deployment. Scores are ordinal planning judgements based on source and test review. The lab supplies no production incident frequencies. Reassess with operational volumes, access permissions, recovery times and loss estimates before adoption.

- **Inherent** uses the stated likelihood and impact before scenario-specific safeguards.
- **Current residual** credits only implemented controls described in the entry. A checked-in test can reduce regression risk without providing a runtime guarantee.
- **Target residual** forecasts the position after verified treatment. It remains a goal until evidence is reviewed. Historical entries target continued operation of the fix.
- Each score shows both factors. Impact stays constant where prevention changes the chance of failure but the same harm follows a successful event. An unchanged current score means the existing controls leave the specific failure path plausible at the same rating.

### Likelihood

| Score | Rating | Meaning |
| --- | --- | --- |
| 1 | Rare | Requires exceptional circumstances |
| 2 | Unlikely | Possible under limited conditions |
| 3 | Possible | Could occur during ordinary operations |
| 4 | Likely | Expected to occur without additional controls |
| 5 | Almost certain | Repeated or near-inevitable occurrence |

### Impact

| Score | Rating | Meaning |
| --- | --- | --- |
| 1 | Negligible | Minimal operational effect |
| 2 | Minor | Limited disruption or investigation |
| 3 | Moderate | Material operational or security consequences |
| 4 | Major | Significant exposure or business disruption |
| 5 | Severe | Potential enterprise-wide compromise or major financial consequences |

### Risk classification matrix

Proposed bands are **Low 1–4**, **Moderate 5–9**, **High 10–16** and **Critical 17–25**. Read down for likelihood and across for impact. For example, a possible omission with major consequences scores 3 × 4 = 12 High. The script's finding severities and the original defect severities are separate classifications.

| Likelihood / Impact | 1 | 2 | 3 | 4 | 5 |
| --- | --- | --- | --- | --- | --- |
| 1 | 1 Low | 2 Low | 3 Low | 4 Low | 5 Moderate |
| 2 | 2 Low | 4 Low | 6 Moderate | 8 Moderate | 10 High |
| 3 | 3 Low | 6 Moderate | 9 Moderate | 12 High | 15 High |
| 4 | 4 Low | 8 Moderate | 12 High | 16 High | 20 Critical |
| 5 | 5 Moderate | 10 High | 15 High | 20 Critical | 25 Critical |

### Treatment strategies

| Strategy | Meaning | TechCorp example |
| --- | --- | --- |
| Mitigate | Reduce likelihood or impact | Protect runtime identity snapshots. |
| Avoid | Remove the risky activity | Keep unneeded administrative write capabilities out of the reporting engine. |
| Transfer | Allocate selected financial or operational consequences through an agreement | Seek contractual protection for an outsourced service. |
| Accept | Formally acknowledge and retain the residual risk | Approve a documented low-impact limitation with a review date. |

Mitigation is proposed for most entries. Removing unnecessary runner authority avoids that specific elevation path. No transfer agreement or signed acceptance is assumed.

### Decision and closure criteria

1. **Triage by current residual risk.** Escalate Critical issues immediately and suspend reliance on affected results. For High issues require independent evidence before acting. Schedule Moderate work with an owner and review date. Monitor Low risks for regression. These are proposed response rules.
2. **Investigate.** Identify the affected runs, decisions, policy version and source batch. Preserve evidence privately. Confirm the relevant facts with HR, directory or business owners before requesting any entitlement change.
3. **Verify.** Use an isolated synthetic fixture and a valid control. For code changes retain the failing pre-fix test, passing post-fix test and full regression result. A rejected assessment must fail at the intended check, return no successful report and publish no completed run. For operating controls retain independent permission, restore or audit evidence as applicable.
4. **Close or escalate.** The proposed owner attaches the evidence, implementation version and reassessed score. Security and the affected business owner confirm the entry's verification criteria and residual exposure before closure. A missed target requires further treatment or explicit, dated acceptance with rationale, approver and review date. Reopen if a regression fails, the control changes or the assumptions no longer hold.

## Risk summary

The first ten entries retain the supplied IDs. RISK-011 through RISK-016 are additional assessment findings. RISK-017 through RISK-020 preserve the four resolved defects. Owners are proposed roles. Entries link to the corresponding scenario and verification procedure.

| Risk | Description | Threat | Inherent | Current | Target | Status |
| --- | --- | --- | --- | --- | --- | --- |
| [RISK-001](#risk-001) | Shared identity snapshot modification | [THR-001](threat-model.md#thr-001) | 3 × 4 = 12 High | 1 × 4 = 4 Low | 1 × 4 = 4 Low | Mitigated |
| [RISK-002](#risk-002) | Incomplete SoD findings | [THR-002](threat-model.md#thr-002) | 3 × 4 = 12 High | 3 × 4 = 12 High | 1 × 4 = 4 Low | Open |
| [RISK-003](#risk-003) | Incomplete Finance Manager conflict coverage | [THR-003](threat-model.md#thr-003) | 3 × 5 = 15 High | 3 × 5 = 15 High | 1 × 5 = 5 Moderate | Open |
| [RISK-004](#risk-004) | Unknown policy properties | [THR-004](threat-model.md#thr-004) | 3 × 3 = 9 Moderate | 3 × 3 = 9 Moderate | 1 × 3 = 3 Low | Open |
| [RISK-005](#risk-005) | References to nonexistent security groups | [THR-005](threat-model.md#thr-005) | 3 × 4 = 12 High | 3 × 4 = 12 High | 1 × 4 = 4 Low | Open |
| [RISK-006](#risk-006) | Incomplete or stale identity exports | [THR-006](threat-model.md#thr-006) | 4 × 4 = 16 High | 3 × 4 = 12 High | 2 × 4 = 8 Moderate | Open |
| [RISK-007](#risk-007) | Unauthorised baseline modification | [THR-007](threat-model.md#thr-007) | 3 × 5 = 15 High | 3 × 5 = 15 High | 1 × 5 = 5 Moderate | Open |
| [RISK-008](#risk-008) | Disclosure of generated reports | [THR-008](threat-model.md#thr-008) | 4 × 4 = 16 High | 2 × 4 = 8 Moderate | 1 × 4 = 4 Low | Open |
| [RISK-009](#risk-009) | Resource exhaustion during assessment | [THR-009](threat-model.md#thr-009) | 4 × 3 = 12 High | 3 × 3 = 9 Moderate | 2 × 3 = 6 Moderate | Open |
| [RISK-010](#risk-010) | Insufficient execution accountability | [THR-010](threat-model.md#thr-010) | 4 × 3 = 12 High | 3 × 3 = 9 Moderate | 1 × 3 = 3 Low | Open |
| [RISK-011](#risk-011) | Substituted assessment workspace | [THR-011](threat-model.md#thr-011) | 3 × 4 = 12 High | 3 × 4 = 12 High | 1 × 4 = 4 Low | Open |
| [RISK-012](#risk-012) | Disputed exported evidence | [THR-012](threat-model.md#thr-012) | 3 × 4 = 12 High | 2 × 4 = 8 Moderate | 1 × 4 = 4 Low | Open |
| [RISK-013](#risk-013) | Disclosure through console capture | [THR-013](threat-model.md#thr-013) | 3 × 4 = 12 High | 3 × 4 = 12 High | 2 × 4 = 8 Moderate | Open |
| [RISK-014](#risk-014) | Storage exhaustion across runs | [THR-014](threat-model.md#thr-014) | 4 × 3 = 12 High | 3 × 3 = 9 Moderate | 2 × 3 = 6 Moderate | Open |
| [RISK-015](#risk-015) | Execution with excessive local privileges | [THR-015](threat-model.md#thr-015) | 3 × 5 = 15 High | 2 × 5 = 10 High | 1 × 5 = 5 Moderate | Open |
| [RISK-016](#risk-016) | Misattributed directory identity | [THR-016](threat-model.md#thr-016) | 3 × 4 = 12 High | 3 × 4 = 12 High | 1 × 4 = 4 Low | Open |
| [RISK-017](#risk-017) | Malformed CSV hid an extra membership field | [THR-017](threat-model.md#thr-017) | 3 × 4 = 12 High | 1 × 4 = 4 Low | 1 × 4 = 4 Low | Resolved |
| [RISK-018](#risk-018) | Contradictory identity exception accepted | [THR-018](threat-model.md#thr-018) | 3 × 5 = 15 High | 1 × 5 = 5 Moderate | 1 × 5 = 5 Moderate | Resolved |
| [RISK-019](#risk-019) | Invalid conflict pair accepted | [THR-019](threat-model.md#thr-019) | 3 × 3 = 9 Moderate | 1 × 3 = 3 Low | 1 × 3 = 3 Low | Resolved |
| [RISK-020](#risk-020) | Duplicate role mappings obscured entitlements | [THR-020](threat-model.md#thr-020) | 3 × 4 = 12 High | 1 × 4 = 4 Low | 1 × 4 = 4 Low | Resolved |

## Known security risks

### RISK-001

**Shared identity snapshot modification**

| Property | Description |
| --- | --- |
| Risk ID | RISK-001 |
| Threat ID | [THR-001](threat-model.md#thr-001) |
| Risk description | A shared object can change the reference used to judge a detector, concealing retained access. |
| Affected asset | A5 · Reference memberships |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | The engine owns the reconciliation results, creates independent detector records with copied arrays and validates returned evidence against the original results and policies. Source fingerprints stay out of detector inputs. |
| Current residual risk | 1 × 4 = 4 Low |
| Proposed treatment | Mitigate · Keep detector fields explicit and extend isolation tests when adding mutable fields. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | IAM engineering lead |
| Verification | [RPT-031 through RPT-039](../testing/test-strategy.md#detector-input-isolation) must keep the original evidence intact, reject false findings and retain nine fixture findings from one reconciliation. Obtain owner and security review before closure. |
| Status | Mitigated |

**Score rationale** · The previous estimate was 2 × 4 = 8 Moderate. The [detector contracts](../architecture/security-reporting.md#detector-inputs-and-ownership) now prevent a faulty component from changing the reference through its input. A future field could reintroduce a shared mutable object. The impact of hiding a privileged grant remains Major. The revised likelihood assumes trusted scripts and awaits owner confirmation.

### RISK-002

**Incomplete SoD findings**

| Property | Description |
| --- | --- |
| Risk ID | RISK-002 |
| Threat ID | [THR-002](threat-model.md#thr-002) |
| Risk description | A successful scan can omit a real conflict and understate exposure. |
| Affected asset | A5 · Complete conflict set |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | The report checks completion, unique IDs and each returned pair. SOD-T22 compares against a full scan in tests. |
| Current residual risk | 3 × 4 = 12 High |
| Proposed treatment | Mitigate · Compare expected and reported identity-rule sets independently. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | IAM engineering lead |
| Verification | Detect a missing hit despite successful completion and accept a genuine empty set. |
| Status | Open |

**Score rationale** · A regression can silently omit a hit. The existing full scan runs only in tests.

### RISK-003

**Incomplete Finance Manager conflict coverage**

| Property | Description |
| --- | --- |
| Risk ID | RISK-003 |
| Threat ID | [THR-003](threat-model.md#thr-003) |
| Risk description | An omitted or incorrectly approved manager prohibition could hide a combination with administration or audit when the officer grant is absent. |
| Affected asset | A2 · Financial duty separation |
| Likelihood | 3 · Possible |
| Impact | 5 · Severe |
| Inherent risk | 3 × 5 = 15 High |
| Existing controls | SOD-006 and SOD-007 directly cover managers with administrators and auditors. [Policy completeness](../architecture/sod-coverage-matrix.md) checks both prohibitions before reconciliation. SOD-004 still covers procurement. |
| Current residual risk | 3 × 5 = 15 High |
| Proposed treatment | Mitigate · Confirm the assumed capabilities and the implemented decisions with Finance, IT Operations and Internal Audit. Review the baseline independently. |
| Target residual risk | 1 × 5 = 5 Moderate |
| Risk owner | Finance process owner |
| Verification | Finance and Audit approve both decisions. Manager-only pair tests and procurement regression agree. |
| Status | Open |

**Score rationale** · Direct rules and [manager regressions](../../tests/pester/regression/SoDReporting.Tests.ps1) now cover grants without Finance Officers. The recorded score awaits owner review of the lab assumptions and residual exposure.

### RISK-004

**Unknown policy properties**

| Property | Description |
| --- | --- |
| Risk ID | RISK-004 |
| Threat ID | [THR-004](threat-model.md#thr-004) |
| Risk description | An approved rule can behave differently from the reviewer’s intent when extra fields are ignored. |
| Affected asset | A2 · Policy meaning |
| Likelihood | 3 · Possible |
| Impact | 3 · Moderate |
| Inherent risk | 3 × 3 = 9 Moderate |
| Existing controls | The detector and report enforce the [five-property SoD allowlist](../architecture/sod-rules.md#validation-and-failure-behaviour). Unknown or repeated properties stop processing before findings or publication. |
| Current residual risk | 3 × 3 = 9 Moderate |
| Proposed treatment | Mitigate · Review the [allowlist tests](../../tests/pester/regression/SoDProperties.Tests.ps1) with the policy owner before changing the schema. |
| Target residual risk | 1 × 3 = 3 Low |
| Risk owner | IAM policy maintainer |
| Verification | Reject unsupported fields with a matching baseline and accept the documented schema. |
| Status | Open |

**Score rationale** · Ordinary policy edits can introduce unsupported semantics and cause incorrect investigations.

### RISK-005

**References to nonexistent security groups**

| Property | Description |
| --- | --- |
| Risk ID | RISK-005 |
| Threat ID | [THR-005](threat-model.md#thr-005) |
| Risk description | Stale group names silently reduce conflict coverage or severity. |
| Affected asset | A2 · Group references |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | Every policy group name must resolve to one active [catalogue entry](../architecture/group-catalog.md#policy-group-references). The report checks the catalogue and three policies against the baseline. A stale catalogue can still misrepresent the directory. |
| Current residual risk | 3 × 4 = 12 High |
| Proposed treatment | Mitigate · Verify the catalogue against the authoritative directory and review the [policy reference tests](../../tests/pester/integration/PolicyGroupReferences.Tests.ps1) with the owner. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | Directory services owner |
| Verification | Retired names fail across all policies. Valid empty groups pass. |
| Status | Open |

**Score rationale** · Renames can occur during routine maintenance. A membership export alone omits empty groups.

### RISK-006

**Incomplete or stale identity exports**

| Property | Description |
| --- | --- |
| Risk ID | RISK-006 |
| Threat ID | [THR-006](threat-model.md#thr-006) |
| Risk description | Replay or equal-count substitution can hide new or retained grants. |
| Affected asset | A1 · Source authenticity and freshness |
| Likelihood | 4 · Likely |
| Impact | 4 · Major |
| Inherent risk | 4 × 4 = 16 High |
| Existing controls | Positive counts, CSV validation, unique HR IDs and start/end file hashes detect some truncation and mid-run changes. |
| Current residual risk | 3 × 4 = 12 High |
| Proposed treatment | Mitigate · Bind exports to authenticated, reconciled batches with freshness limits. |
| Target residual risk | 2 × 4 = 8 Moderate |
| Risk owner | Identity data operations lead |
| Verification | Reject replay, mixed batches and replacement rows. Accept a current matched batch. |
| Status | Open |

**Score rationale** · Export retries and timing skew are plausible routine faults. Stable bytes establish no collection time.

### RISK-007

**Unauthorised baseline modification**

| Property | Description |
| --- | --- |
| Risk ID | RISK-007 |
| Threat ID | [THR-007](threat-model.md#thr-007) |
| Risk description | An editor able to approve their own changes can remove effective policy checks. |
| Affected asset | A3 · Policy approval reference |
| Likelihood | 3 · Possible |
| Impact | 5 · Severe |
| Inherent risk | 3 × 5 = 15 High |
| Existing controls | Strict baseline structure and hash comparisons detect policy-only changes. The selected workspace also contains the baseline. |
| Current residual risk | 3 × 5 = 15 High |
| Proposed treatment | Mitigate · Require an independent protected approval reference. |
| Target residual risk | 1 × 5 = 5 Moderate |
| Risk owner | Security governance lead |
| Verification | Joint policy and local baseline replacement fails verification. Independent release succeeds. |
| Status | Open |

**Score rationale** · The hash gate blocks an isolated edit. It offers no independent protection when the same writer controls the baseline and the policy.

### RISK-008

**Disclosure of generated reports**

| Property | Description |
| --- | --- |
| Risk ID | RISK-008 |
| Threat ID | [THR-008](threat-model.md#thr-008) |
| Risk description | Copied evidence can reveal privileged memberships beyond the reviewer group. |
| Affected asset | A6 · Stored reports |
| Likelihood | 4 · Likely |
| Impact | 4 · Major |
| Inherent risk | 4 × 4 = 16 High |
| Existing controls | Optional export, private new directories, restrictive Unix file modes and an owner-only Windows access control list (ACL) for new directories limit direct reads. |
| Current residual risk | 2 × 4 = 8 Moderate |
| Proposed treatment | Mitigate · Restrict, encrypt and expire stored evidence and copies. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | Security operations lead |
| Verification | Check second-user denial, restoration, encryption and expiry on supported platforms. |
| Status | Open |

**Score rationale** · Local permissions reduce exposure at creation. Copies can escape those permissions.

### RISK-009

**Resource exhaustion during assessment**

| Property | Description |
| --- | --- |
| Risk ID | RISK-009 |
| Threat ID | [THR-009](threat-model.md#thr-009) |
| Risk description | Input volume or matching density can prevent a timely review. |
| Affected asset | A8 · Memory and CPU |
| Likelihood | 4 · Likely |
| Impact | 3 · Moderate |
| Inherent risk | 4 × 3 = 12 High |
| Existing controls | Membership sets and indexed candidate rules reduce repeated work. Whole files and findings are held in memory. |
| Current residual risk | 3 × 3 = 9 Moderate |
| Proposed treatment | Mitigate · Enforce tested size and execution budgets. |
| Target residual risk | 2 × 3 = 6 Moderate |
| Risk owner | Platform engineering lead |
| Verification | At-limit jobs finish on time. Over-limit jobs fail safely. |
| Status | Open |

**Score rationale** · Indexing reduces scan cost but leaves memory dependent on input size. Even with limits, legitimate spikes may exceed the approved budget.

### RISK-010

**Insufficient execution accountability**

| Property | Description |
| --- | --- |
| Risk ID | RISK-010 |
| Threat ID | [THR-010](threat-model.md#thr-010) |
| Risk description | A disputed or failed assessment may lack attributable evidence. |
| Affected asset | A7 · Execution provenance |
| Likelihood | 4 · Likely |
| Impact | 3 · Moderate |
| Inherent risk | 4 × 3 = 12 High |
| Existing controls | Successful reports include a run ID, UTC timestamp, duration, controls and source hashes. Errors identify the failed stage. |
| Current residual risk | 3 × 3 = 9 Moderate |
| Proposed treatment | Mitigate · Record actor, code version, start and outcome independently. |
| Target residual risk | 1 × 3 = 3 Low |
| Risk owner | Security monitoring lead |
| Verification | Two test operators are distinguishable across success and failure. Prior events resist alteration. |
| Status | Open |

**Score rationale** · Successful runs are distinguishable. Failed attempts and operator identity lack comparable evidence.

## Additional identified risks

### RISK-011

**Substituted assessment workspace**

| Property | Description |
| --- | --- |
| Risk ID | RISK-011 |
| Threat ID | [THR-011](threat-model.md#thr-011) |
| Risk description | A valid report from another workspace can be mistaken for evidence about the intended population. |
| Affected asset | A1, A3 · Assessed population and baseline |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | Root and link checks reject some unsafe paths. ROOT-001 verifies that code loads from the installation. |
| Current residual risk | 3 × 4 = 12 High |
| Proposed treatment | Mitigate · Bind the job to a permitted root and population. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | Assessment service owner |
| Verification | Wrong valid root rejected. Correct population recorded. |
| Status | Open |

**Score rationale** · The risk requires a caller with control of workspace selection. Path validity alone cannot prove scope.

### RISK-012

**Disputed exported evidence**

| Property | Description |
| --- | --- |
| Risk ID | RISK-012 |
| Threat ID | [THR-012](threat-model.md#thr-012) |
| Risk description | A changed export with a replaced checksum can obscure the original decision record. |
| Affected asset | A6, A7 · Published evidence and digests |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | Unique run directories, private permissions and SHA256SUMS.txt detect accidental changes if the manifest remains trustworthy. |
| Current residual risk | 2 × 4 = 8 Moderate |
| Proposed treatment | Mitigate · Archive output digests independently and verify before review. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | Audit evidence custodian |
| Verification | Reject joint replacement against the archived digest. Accept the original. |
| Status | Open |

**Score rationale** · A writer needs access to both artefacts. The local checksum has no independent witness.

### RISK-013

**Disclosure through console capture**

| Property | Description |
| --- | --- |
| Risk ID | RISK-013 |
| Threat ID | [THR-013](threat-model.md#thr-013) |
| Risk description | Job logs can disclose full findings despite export being disabled. |
| Affected asset | A6 · In-memory findings |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | Stage-level report errors limit failure details. The caller still receives the full object on success. |
| Current residual risk | 3 × 4 = 12 High |
| Proposed treatment | Mitigate · Limit log output to approved summary fields. |
| Target residual risk | 2 × 4 = 8 Moderate |
| Risk owner | Automation owner |
| Verification | No synthetic marker appears in either success or failure logs. |
| Status | Open |

**Score rationale** · Routine diagnostic logging can capture results without triggering the export controls.

### RISK-014

**Storage exhaustion across runs**

| Property | Description |
| --- | --- |
| Risk ID | RISK-014 |
| Threat ID | [THR-014](threat-model.md#thr-014) |
| Risk description | Accumulated exports can prevent the next publication. |
| Affected asset | A8 · Publication space |
| Likelihood | 4 · Likely |
| Impact | 3 · Moderate |
| Inherent risk | 4 × 3 = 12 High |
| Existing controls | Exports are optional. Staging and cleanup reduce partial results. Successful run directories persist. |
| Current residual risk | 3 × 3 = 9 Moderate |
| Proposed treatment | Mitigate · Set storage reserves, alerts and retention with holds. |
| Target residual risk | 2 × 3 = 6 Moderate |
| Risk owner | Storage service owner |
| Verification | Simulated exhaustion preserves history. Recovery permits the next export. |
| Status | Open |

**Score rationale** · Repeated publication grows storage even with normal input sizes. Staging cannot reclaim old runs.

### RISK-015

**Execution with excessive local privileges**

| Property | Description |
| --- | --- |
| Risk ID | RISK-015 |
| Threat ID | [THR-015](threat-model.md#thr-015) |
| Risk description | An installation editor could inherit excess runner authority through a modified helper. |
| Affected asset | A4 · Runner authority |
| Likelihood | 3 · Possible |
| Impact | 5 · Severe |
| Inherent risk | 3 × 5 = 15 High |
| Existing controls | Helpers load relative to the installed script. Normal reporting performs no directory-service changes or remediation. |
| Current residual risk | 2 × 5 = 10 High |
| Proposed treatment | Avoid · Remove administrative privileges and separate deployment from execution. |
| Target residual risk | 1 × 5 = 5 Moderate |
| Risk owner | Endpoint security lead |
| Verification | Operators cannot change helpers. Runner can publish but cannot modify approval or directory state. |
| Status | Open |

**Score rationale** · Cross-account elevation needs an unsafe permission combination. The potential impact depends on runner scope.

### RISK-016

**Misattributed directory identity**

| Property | Description |
| --- | --- |
| Risk ID | RISK-016 |
| Threat ID | [THR-016](threat-model.md#thr-016) |
| Risk description | An old grant can be attributed to a new person with a recycled employee ID. |
| Affected asset | A1, A5 · Identity binding |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | The importer rejects duplicate HR IDs. Reconciliation preserves unmatched directory IDs and normalises joins. |
| Current residual risk | 3 × 4 = 12 High |
| Proposed treatment | Mitigate · Use stable subject bindings with lifecycle checks. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | HR identity data owner |
| Verification | Reused ID is quarantined. Stable identity joins correctly. |
| Status | Open |

**Score rationale** · A recycled ID can be unique within every individual batch. The present join cannot distinguish successive owners.

## Previously resolved security findings

The [test strategy](../testing/test-strategy.md#security-regressions) and [regression suite](../../tests/pester/regression/SecurityRegressions.Tests.ps1) trace the fixes in `fa724f3`. The original four failing **cases** covered three defects because RPT-029 had separate blank and null cases. Duplicate role keys were identified in the expanded work. The [recorded post-fix run](../testing/test-strategy.md#verification-after-the-evidence-validation-fixes) reports 24 passing security regressions and 184 passing tests overall. These are historical results. Windows ACL behaviour remains unverified by that macOS run.

| Original finding | Original severity | Before correction | Regression and required outcome |
| --- | --- | --- | --- |
| SEC-026-001 | High | A malformed membership row published a run. | RPT-027 rejects the unexpected field before conversion. |
| SEC-026-002 | High | A false no-access classification published a run. | RPT-028 rejects contradictory evidence and substituted privileges. |
| SEC-026-003 | Medium | Both blank and null conflict pairs published runs. | RPT-029 checks pair contents against rule and identity. |
| SEC-026-004 | High | Ambiguous role definitions survived policy ingestion. | RPT-030 rejects all three duplicate forms even with matching policy hashes. |

Resolved means the specific defect has a documented correction and regression evidence. Continue monitoring the remaining score. RISK-002 still covers omitted pairs. RISK-001 separately addresses detector inputs, which were outside the original fix for incorrect exception outputs.

### RISK-017

**Malformed CSV hid an extra membership field** · SEC-026-001 · Original severity High

| Property | Description |
| --- | --- |
| Risk ID | RISK-017 |
| Threat ID | [THR-017](threat-model.md#thr-017) |
| Risk description | A malformed row could hide administrator access. |
| Affected asset | A1 · Membership evidence |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | The importer parses quoted logical records and requires each record width to match the validated header. |
| Current residual risk | 1 × 4 = 4 Low |
| Proposed treatment | Mitigate · Retain strict CSV width validation. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | IAM ingestion maintainer |
| Verification | RPT-027 blocks publication while valid quoted fields pass. |
| Status | Resolved |

**Score rationale** · Malformed rows once survived the count check. Exact record-width validation now blocks this case.

### RISK-018

**Contradictory identity exception accepted** · SEC-026-002 · Original severity High

| Property | Description |
| --- | --- |
| Risk ID | RISK-018 |
| Threat ID | [THR-018](threat-model.md#thr-018) |
| Risk description | A misleading offboarding classification could suppress investigation. |
| Affected asset | A5 · Offboarding evidence |
| Likelihood | 3 · Possible |
| Impact | 5 · Severe |
| Inherent risk | 3 × 5 = 15 High |
| Existing controls | The report verifies status, classification, memberships, privilege subset, severity and flags. The detector clones its group array. |
| Current residual risk | 1 × 5 = 5 Moderate |
| Proposed treatment | Mitigate · Retain snapshot and privilege cross-checks. |
| Target residual risk | 1 × 5 = 5 Moderate |
| Risk owner | Identity exceptions maintainer |
| Verification | RPT-028 blocks false no-access claims and substituted privileges. |
| Status | Resolved |

**Score rationale** · A false reassurance about administrative access carries severe consequences. Cross-checks block this contradiction.

### RISK-019

**Invalid conflict pair accepted** · SEC-026-003 · Original severity Medium

| Property | Description |
| --- | --- |
| Risk ID | RISK-019 |
| Threat ID | [THR-019](threat-model.md#thr-019) |
| Risk description | A structurally present but invalid pair could trigger an unsupported investigation. |
| Affected asset | A5 · Conflict evidence |
| Likelihood | 3 · Possible |
| Impact | 3 · Moderate |
| Inherent risk | 3 × 3 = 9 Moderate |
| Existing controls | Two distinct nonblank strings must match the approved pair, observed memberships and rule severity. |
| Current residual risk | 1 × 3 = 3 Low |
| Proposed treatment | Mitigate · Keep pair, rule, severity and membership checks. |
| Target residual risk | 1 × 3 = 3 Low |
| Risk owner | SoD detector maintainer |
| Verification | RPT-029 blocks both blank and null variants. |
| Status | Resolved |

**Score rationale** · Invalid evidence prompted misdirected review. The fix validates returned pairs and leaves omission risk separate.

### RISK-020

**Duplicate role mappings obscured entitlements** · SEC-026-004 · Original severity High

| Property | Description |
| --- | --- |
| Risk ID | RISK-020 |
| Threat ID | [THR-020](threat-model.md#thr-020) |
| Risk description | Duplicate definitions could change the role against which access is evaluated. |
| Affected asset | A2 · Expected access |
| Likelihood | 3 · Possible |
| Impact | 4 · Major |
| Inherent risk | 3 × 4 = 12 High |
| Existing controls | The importer enumerates raw JSON properties and rejects equivalent decoded, trimmed, case-insensitive role names before insertion. |
| Current residual risk | 1 × 4 = 4 Low |
| Proposed treatment | Mitigate · Keep pre-conversion role uniqueness checks. |
| Target residual risk | 1 × 4 = 4 Low |
| Risk owner | IAM policy maintainer |
| Verification | RPT-030 blocks exact, escaped and normalised duplicates with matched fingerprints. |
| Status | Resolved |

**Score rationale** · One ambiguous mapping can affect a whole role. The parser now rejects the ambiguity independently of the hash.
