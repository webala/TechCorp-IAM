# TechCorp IAM threat model

**Scope** · Local PowerShell assessment with detector input isolation · Synthetic lab · STRIDE

The main security decision is whether an analyst can rely on a successful report. A missing conflict can look exactly like a clean result. The [risk register](risk-register.md) prioritises the conditions that could produce that outcome, expose identity data or prevent review.

## System and scope

[New-IdentitySecurityReport.ps1](../../scripts/New-IdentitySecurityReport.ps1) captures eight local files, reconciles HR records with observed directory groups, checks identity exceptions and separation of duties (SoD), then returns a report. It can also publish files. The assessment reads identity data without changing entitlements. It has no live directory connection or payment approval function.

The model covers input selection, local parsing, policy interpretation, in-process data exchange, validation, aggregation, export and the handoff to a reviewer. Upstream export generation, the actual permissions behind groups, authentication infrastructure, transaction history, access changes and downstream ticket systems are outside the engine. Their interfaces still affect the reliability of its conclusions. Standalone detector calls lack the full report's publication checks.

## Security objectives

1. Bind each assessment to the intended population, period, approved policy and installed code.
2. Preserve every observed grant and every applicable conflict through processing. Stop publication if evidence is ambiguous, inconsistent or incomplete.
3. Keep identity records and findings available only to authorised reviewers. Minimise copies and retain enough independent evidence to investigate a disputed run.
4. Complete within the review window or report failure clearly. A failed assessment must never count as a clean assessment.
5. Keep investigation separate from authorisation. A recommendation grants no permission to change access.

## Assumptions and ownership

- HR owns employment records. Directory operations owns membership exports. Both use stable, unique employee identifiers and deliver a coherent batch. The engine cannot establish those facts from counts.
- Business owners define incompatible duties. IAM maps these to group names. Security reviews changes and the baseline independently. The repository alone cannot demonstrate separation of these roles.
- An authorised operator selects the installation and workspace. The operating system, PowerShell host and installed scripts are trusted. Consider accidental errors, unauthorised local writers, faulty detectors and misuse by authorised readers. Arbitrary code in the process has the runner's authority.
- Only synthetic data belongs in the lab. Ratings estimate consequences if the equivalent assessment informs business decisions. They do not imply a production deployment, observed incidents or real personal data.
- Assume no independent audit service, protected backup, encryption or external approval mechanism unless the operator supplies evidence. Proposed controls below are verification requirements for future work.

## Asset inventory and CIA ratings

C means confidentiality, I integrity and A availability. High means compromise could expose sensitive access, reverse a security decision or block a required review. Medium means material but recoverable disruption or limited exposure. Low means limited sensitivity or easy replacement.

| ID | Asset | C | I | A | Why it matters |
| --- | --- | --- | --- | --- | --- |
| A1 | HR and membership exports | High | High | High | Link identity, employment and grants. Omitted rows change decisions. |
| A2 | Group catalogue, role mappings, privileged groups and SoD rules | Medium | High | High | Define expected and incompatible access. |
| A3 | Baseline counts and approved policy fingerprints | Low | High | High | Determine which inputs pass the report gate. |
| A4 | Installed scripts and runner privileges | High | High | High | The execution identity can read evidence and publish results. |
| A5 | Reconciled snapshot and detector evidence | High | High | High | The report uses one reference to validate findings and calculate compliance. |
| A6 | Report object, JSON and CSV | High | High | Medium | Reveal identity risks and guide investigations. Regeneration needs the original batch. |
| A7 | Run metadata, source digests and export checksums | Medium | High | Medium | Support comparison and investigation of disputed evidence. |
| A8 | Memory, CPU, storage and assessment window | Low | High | High | A missed run can delay offboarding and conflict review. |

## Data flow

```mermaid
flowchart TD
    HR["HR and directory custodians"] -->|TB1| CSV[("employees.csv and memberships.csv")]
    Owners["Policy owners and baseline reviewer"] -->|TB2| POL[("Catalogue, role, privilege and SoD policies, requirements and baseline")]
    Operator["Operator and installed scripts"] -->|TB3 workspace and format| Read["Read eight files and check policy hashes against baseline"]
    CSV --> Read
    POL --> Read
    Read --> Validate["Validate row counts, catalogue, policy structures and group references"]
    Validate --> Coverage["Verify SoD requirements and pair coverage"]
    Coverage --> Compare["Reconcile once"]
    Coverage -.-> Fail
    Compare --> Snap[("Report-owned snapshot and source hashes")]
    Snap --> ExInput["Copy unresolved and directory-only records with privilege policy"]
    Snap --> SoDInput["Copy IDs and observed groups for all identities with SoD policy"]
    ExInput -->|TB4| Exceptions["Classify exceptions"]
    SoDInput -->|TB4| Conflicts["Match observed group pairs"]
    Snap -->|Drift and reference evidence| Check["Validate findings and aggregate risk"]
    Exceptions -->|Evidence and privilege set| Check
    Conflicts -->|Hits and completion flag| Check
    Check --> Verify["Recheck eight source hashes"]
    Verify -->|Default| Return["Return report object"]
    Verify -->|Export requested| Stage["Stage JSON or CSV or both with checksums"]
    Stage -->|TB5 directory rename| Store[("Private run directory")]
    Store --> Return
    Return -->|TB6| Analyst["Analyst and evidence consumers"]
    Store -->|TB6| Analyst
    Read -.-> Fail["On error stop without returning a successful report"]
    Validate -.-> Fail
    Compare -.-> Fail
    ExInput -.-> Fail
    SoDInput -.-> Fail
    Exceptions -.-> Fail
    Conflicts -.-> Fail
    Check -.-> Fail
    Verify -.-> Fail
    Stage -.-> Fail
```

Dotted paths represent detected failures. The exporter attempts to remove its pending directory on failure. A process crash can interrupt cleanup. A successful report with zero findings differs from failure. A null compliance rate means no employee was eligible for comparison.

## Trust boundaries

| ID | Crossing | What the recipient must establish |
| --- | --- | --- |
| TB1 | HR and directory producers to local CSV inputs | Source, freshness, population, record shape and identity binding. |
| TB2 | Policy authors and baseline reviewer to assessment | Authorised policy, meaningful group references and independent approval. |
| TB3 | Operator, selected workspace and script installation to process | Trusted code, intended paths and minimum runner privileges. |
| TB4 | Report to detectors and back to validator | Each detector receives separate mutable records. The report checks returned evidence against its own reference. This boundary assumes trusted code in one process. |
| TB5 | Report process to local filesystem | Private destination, complete publication, available capacity and integrity after writing. |
| TB6 | In-memory or stored evidence to humans and tools | Authorised recipients, provenance, safe interpretation and accountable decisions. |

## Implemented controls and evidence

| Stage | Behaviour visible in the implementation | Evidence to review |
| --- | --- | --- |
| Input gate | Strict UTF-8 decoding, path and link checks, positive baseline counts, five pinned policy hashes, exact CSV columns and logical field counts, unique employee IDs and unambiguous role keys. | [Importer](../../scripts/Import-IdentityData.ps1), [ingestion tests](../../tests/pester/integration/Import-IdentityData.Tests.ps1), [report tests](../../tests/pester/integration/New-IdentitySecurityReport.Tests.ps1) RPT-011 through RPT-014 |
| Reconciliation | Trimmed, case-insensitive set comparison. Retains directory-only IDs. Invalid status, termination and unknown roles leave compliance undecided. | [Comparison](../../scripts/Compare-IdentityAccess.ps1), [reconciliation design](../architecture/identity-reconciliation.md) |
| Detector inputs | The engine creates separate records and copies the nested arrays each detector needs. It keeps source fingerprints and compliance calculations under its control. | [Input contracts](../architecture/security-reporting.md#detector-inputs-and-ownership), [isolation tests](../../tests/pester/regression/DetectorIsolation.Tests.ps1) |
| Detectors | [Exception detection](../../scripts/Find-IdentityExceptions.ps1) copies actual groups. [Conflict detection](../../scripts/Find-AccessConflicts.ps1) validates all rules, indexes both groups and checks actual memberships across identity states. | [Exception tests](../../tests/pester/integration/Find-IdentityExceptions.Tests.ps1), [conflict tests](../../tests/pester/integration/Find-AccessConflicts.Tests.ps1) including full-scan comparison SOD-T22 |
| Publication gate | Independently indexes captured rules and privileges, requires one exception per unresolved ID, validates returned hits, rejects duplicate finding IDs and rechecks source hashes. Reports errors by stage. | [Reporting design](../architecture/security-reporting.md), RPT-015 through RPT-018 and [security regressions](../../tests/pester/regression/SecurityRegressions.Tests.ps1) |
| Export | Memory only by default. [Exporter](../../scripts/Export-IdentityReport.ps1) creates private run directories, projects spreadsheet-sensitive CSV cells as text, writes SHA-256 checksums and renames the staging directory. JSON retains original types. | [Export tests](../../tests/pester/integration/Export-IdentityReport.Tests.ps1) RPT-019 through RPT-026 and EXP-001 through EXP-003 |

**Synthetic decision example.** In the [documented lab case](../architecture/security-reporting.md), `EMP006` has Critical excess access and a Critical `SOD-002` conflict. Count two findings and one Critical identity. The analyst should confirm the grants with both owners, investigate how they arose and obtain approval before any access change. Verify with fresh exports. Neither a high score nor a successful run authorises remediation.

## Policy coverage and verification approach

The [FinanceManager mapping](../../data/role-mappings.json) expects both `SG-Finance-Managers` and `SG-Finance-Officers`. The [nine configured rules](../../data/sod-rules.json) match **observed** groups. These synthetic examples follow directly from the [rule catalogue](../architecture/sod-rules.md) and assume exactly the two groups listed.

| Observed groups | Current SoD outcome | Review decision |
| --- | --- | --- |
| `SG-Finance-Managers` and `SG-Procurement-Officers` | SOD-004, Critical | Investigate the high-value approval conflict. |
| `SG-Finance-Managers` and `SG-IT-Admins` | SOD-006, Critical | Investigate high-value approval combined with administration. |
| `SG-Finance-Managers` and `SG-Auditors` | SOD-007, Critical | Investigate high-value approval combined with audit. |

These are policy walkthroughs. A separate drift finding may exist. Check effective permissions with the owners of the [access control matrix](../architecture/access-control-matrix.md) before approving new prohibitions. Static pairs cannot determine who created or approved a transaction.

For future tests, use isolated synthetic fixtures and copied scripts for detector faults. Establish a valid run first. Match the fixture baseline when testing parsing and leave it unchanged when testing unapproved edits. Require failure at the intended stage with no successful report or completed export. For disclosure, availability and privilege tests, also check effective permissions, logs or recovery as specified below. Never modify a real directory to test a report.

## STRIDE scenarios

Each scenario has one primary category. **Open** means a gap remains. **Mitigated** refers to the specific regression covered by a fix. **Accepted** would require recorded approval. Verification describes the required result, including proposed tests. The [test strategy](../testing/test-strategy.md) records prior runs.

| STRIDE category | Count | Scenarios |
| --- | --- | --- |
| Spoofing | 3 | [THR-006](#thr-006), [THR-011](#thr-011), [THR-016](#thr-016) |
| Tampering | 9 | [THR-001](#thr-001), [THR-002](#thr-002), [THR-004](#thr-004), [THR-005](#thr-005), [THR-007](#thr-007), [THR-017](#thr-017), [THR-018](#thr-018), [THR-019](#thr-019), [THR-020](#thr-020) |
| Repudiation | 2 | [THR-010](#thr-010), [THR-012](#thr-012) |
| Information disclosure | 2 | [THR-008](#thr-008), [THR-013](#thr-013) |
| Denial of service | 2 | [THR-009](#thr-009), [THR-014](#thr-014) |
| Elevation of privilege | 2 | [THR-003](#thr-003), [THR-015](#thr-015) |

### THR-001

**Shared identity snapshot modification** · [RISK-001](risk-register.md#risk-001)

| Property | Description |
| --- | --- |
| Threat ID | THR-001 |
| STRIDE category | Tampering |
| Affected component | Report orchestrator and detectors |
| Affected asset | A5 · Reference memberships |
| Trust boundary | TB4 |
| Threat scenario | A detector changes a nested membership array before validation. Later checks compare findings against the altered state. |
| Preconditions | A component holds a writable reference to the shared snapshot. |
| Business impact | A retained administrative grant can escape offboarding review. |
| Existing controls | The engine owns the reconciliation results, creates independent detector records with copied arrays and validates returned evidence against the original results and policies. Source fingerprints stay out of detector inputs. |
| Proposed mitigation | Review every new detector field for mutable references and extend the mutation tests. Isolate execution at the process boundary if detectors become untrusted. |
| Verification | [RPT-031 through RPT-039](../testing/test-strategy.md#detector-input-isolation) check rejection of false evidence, independence of nested data and preservation of normal results with one reconciliation. |
| Status | Mitigated |

### THR-002

**Incomplete SoD findings** · [RISK-002](risk-register.md#risk-002)

| Property | Description |
| --- | --- |
| Threat ID | THR-002 |
| STRIDE category | Tampering |
| Affected component | Conflict detector and report validator |
| Affected asset | A5 · Complete conflict set |
| Trust boundary | TB4 |
| Threat scenario | The detector returns one valid match, drops a second and still signals completion. |
| Preconditions | Two or more rules match and the omitted result leaves the other hits valid. |
| Business impact | Reviewers overlook incompatible duties and may clear a conflicted identity. |
| Existing controls | The report checks completion, unique IDs and each returned pair. SOD-T22 compares against a full scan in tests. |
| Proposed mitigation | Independently derive the expected identity and rule pairs from protected inputs and require exact set equality. |
| Verification | Omit one of two hits with completion true. Block publication. Accept both a complete two-hit run and a genuine zero-hit run. |
| Status | Open |

### THR-003

**Incomplete Finance Manager conflict coverage** · [RISK-003](risk-register.md#risk-003)

| Property | Description |
| --- | --- |
| Threat ID | THR-003 |
| STRIDE category | Elevation of privilege |
| Affected component | SoD policy and observed group matching |
| Affected asset | A2 · Financial duty separation |
| Trust boundary | TB2 |
| Threat scenario | A manager can combine high-value payment approval with account administration or audit authority without an officer-based SoD alert. |
| Preconditions | Manager membership conveys payment authority and IT Admins or Auditors membership is present without Finance Officers. |
| Business impact | An individual could control the accounts used to approve payments or review their own high-value transactions. |
| Existing controls | SOD-006 and SOD-007 directly cover managers with administrators and auditors. [Policy completeness](../architecture/sod-coverage-matrix.md) checks both prohibitions before reconciliation. SOD-004 still covers procurement. |
| Proposed mitigation | Confirm the assumed permissions with business owners and protect the decisions and baseline independently. |
| Verification | Exercise manager plus admin and manager plus auditor without officers. Require the approved outcomes for both, no pair hit for either group alone and unchanged SOD-004 behaviour. See [RPT-055 through RPT-064](../../tests/pester/regression/SoDReporting.Tests.ps1). |
| Status | Open |

### THR-004

**Unknown policy properties** · [RISK-004](risk-register.md#risk-004)

| Property | Description |
| --- | --- |
| Threat ID | THR-004 |
| STRIDE category | Tampering |
| Affected component | SoD rule parser |
| Affected asset | A2 · Policy meaning |
| Trust boundary | TB2 |
| Threat scenario | A reviewer expects an unsupported field such as `Enabled` to disable a rule. Silently ignoring that field would leave the rule active. |
| Preconditions | The required fields remain valid and the baseline matches the edited file. |
| Business impact | Analysts act on policy semantics that differ from the approved intent. |
| Existing controls | The detector and report enforce the [five-property SoD allowlist](../architecture/sod-rules.md#validation-and-failure-behaviour). Unknown or repeated properties stop processing before findings or publication. |
| Proposed mitigation | Require a reviewed schema change and regression tests before supporting any additional property. |
| Verification | With a matching test baseline, reject `Enabled` and misspelled extra fields before findings. Accept the five-field control. |
| Status | Open |

### THR-005

**References to nonexistent security groups** · [RISK-005](risk-register.md#risk-005)

| Property | Description |
| --- | --- |
| Threat ID | THR-005 |
| STRIDE category | Tampering |
| Affected component | Policy review and group lookup |
| Affected asset | A2 · Group references |
| Trust boundary | TB2 |
| Threat scenario | A renamed or misspelled group stays in a rule or privilege list. Exact name matching silently misses the real grant. |
| Preconditions | An approved policy and stale catalogue both retain a name that has changed in the directory. |
| Business impact | Privileged access can be underrated or a conflict missed across many identities. |
| Existing controls | Every policy group name must resolve to one active [catalogue entry](../architecture/group-catalog.md#policy-group-references). The report checks the catalogue and three policies against the baseline. A stale catalogue can still misrepresent the directory. |
| Proposed mitigation | Have directory owners verify catalogue freshness and completeness independently, including active groups with zero members. |
| Verification | Reject a retired name in each policy type. Accept an existing group with zero members and detect its first synthetic grant. |
| Status | Open |

### THR-006

**Incomplete or stale identity exports** · [RISK-006](risk-register.md#risk-006)

| Property | Description |
| --- | --- |
| Threat ID | THR-006 |
| STRIDE category | Spoofing |
| Affected component | Export intake and batch selection |
| Affected asset | A1 · Source authenticity and freshness |
| Trust boundary | TB1 |
| Threat scenario | An old membership file is presented as current, or a duplicate replaces a missing row while totals remain unchanged. |
| Preconditions | A stale or mixed batch passes structural validation and expected counts. |
| Business impact | A terminated account or new privileged grant may remain uninvestigated. |
| Existing controls | Positive counts, CSV validation, unique HR IDs and start/end file hashes detect some truncation and mid-run changes. |
| Proposed mitigation | Require authenticated producer manifests with batch identity, time window, population reconciliation and file digests. Reject replay and mixed batches. |
| Verification | Reject stale, mixed and equal-count substituted inputs. Require a fresh matched batch to pass and any incomplete producer reconciliation to fail. |
| Status | Open |

### THR-007

**Unauthorised baseline modification** · [RISK-007](risk-register.md#risk-007)

| Property | Description |
| --- | --- |
| Threat ID | THR-007 |
| STRIDE category | Tampering |
| Affected component | Baseline review and input gate |
| Affected asset | A3 · Policy approval reference |
| Trust boundary | TB2 |
| Threat scenario | A writer replaces both the SoD policy and its expected fingerprint, making a removed rule appear approved. |
| Preconditions | One principal can change inputs and their baseline without an independent approval check. |
| Business impact | A systemic policy change can suppress conflicts across the assessment population. |
| Existing controls | Strict baseline structure and hash comparisons detect policy-only changes. The selected workspace also contains the baseline. |
| Proposed mitigation | Separate baseline approval from input writes. Verify the approved release against an independently protected reference before use. |
| Verification | As a synthetic data writer, fail to update the protected reference. Reject a locally consistent policy and baseline swap. Accept an independently approved release. |
| Status | Open |

### THR-008

**Disclosure of generated reports** · [RISK-008](risk-register.md#risk-008)

| Property | Description |
| --- | --- |
| Threat ID | THR-008 |
| STRIDE category | Information disclosure |
| Affected component | Export directory and evidence handling |
| Affected asset | A6 · Stored reports |
| Trust boundary | TB5, TB6 |
| Threat scenario | An unauthorised reader obtains a copied run directory, backup or retained export. |
| Preconditions | An operator exports evidence and storage or redistribution permissions expose it. |
| Business impact | Employee IDs, privileged assignments and investigation priorities become visible to unauthorised parties. |
| Existing controls | Optional export, private new directories, restrictive Unix file modes and an owner-only Windows access control list (ACL) for new directories limit direct reads. |
| Proposed mitigation | Use approved encrypted storage, restrict copies and backups, minimise exports and enforce a retention schedule. |
| Verification | Verify owner access and second-user denial on Unix and Windows, including restored copies. Check encryption evidence and expiry of a test run. |
| Status | Open |

### THR-009

**Resource exhaustion during assessment** · [RISK-009](risk-register.md#risk-009)

| Property | Description |
| --- | --- |
| Threat ID | THR-009 |
| STRIDE category | Denial of service |
| Affected component | Snapshot reader, parser and aggregation |
| Affected asset | A8 · Memory and CPU |
| Trust boundary | TB1, TB2 |
| Threat scenario | Large inputs or dense rule matches exhaust memory or CPU before a report can finish. |
| Preconditions | The workspace supplies more bytes, records or matching pairs than the runner can sustain. |
| Business impact | A scheduled review misses its window and urgent grants go unchecked. |
| Existing controls | Membership sets and indexed candidate rules reduce repeated work. Whole files and findings are held in memory. |
| Proposed mitigation | Set measured limits on bytes before reading, record sizes, rule counts and finding volume. Bound worker time and memory. |
| Verification | Use bounded synthetic inputs at and just above each agreed limit. Require timely success within budget or controlled failure without publication. |
| Status | Open |

### THR-010

**Insufficient execution accountability** · [RISK-010](risk-register.md#risk-010)

| Property | Description |
| --- | --- |
| Threat ID | THR-010 |
| STRIDE category | Repudiation |
| Affected component | Run initiation and audit trail |
| Affected asset | A7 · Execution provenance |
| Trust boundary | TB3, TB6 |
| Threat scenario | An operator disputes running an assessment or suppresses evidence of a failed attempt. |
| Preconditions | Run metadata is local and no independent actor-bound event is required. |
| Business impact | Investigators cannot establish who initiated a disputed run or explain a review gap. |
| Existing controls | Successful reports include a run ID, UTC timestamp, duration, controls and source hashes. Errors identify the failed stage. |
| Proposed mitigation | Record start and outcome in a restricted append-only audit service with a pseudonymous actor reference, code version and run ID. |
| Verification | Correlate one success and one forced failure to distinct test operators. Verify the runner cannot alter prior events and no identity rows enter the log. |
| Status | Open |

### THR-011

**Substituted assessment workspace** · [RISK-011](risk-register.md#risk-011)

| Property | Description |
| --- | --- |
| Threat ID | THR-011 |
| STRIDE category | Spoofing |
| Affected component | Project root selection |
| Affected asset | A1, A3 · Assessed population and baseline |
| Trust boundary | TB3 |
| Threat scenario | An operator selects a valid but unrelated project tree and presents the result as the intended review. |
| Preconditions | The caller can choose an absolute workspace containing internally consistent inputs. |
| Business impact | A clean assessment may be attributed to a population that was never assessed. |
| Existing controls | Root and link checks reject some unsafe paths. ROOT-001 verifies that code loads from the installation. |
| Proposed mitigation | Bind each authorised job to a protected workspace and expected population identifier. Record that identifier in the evidence. |
| Verification | Offer two valid synthetic roots. Reject the wrong root for the job and verify the right population identifier in the accepted report. |
| Status | Open |

### THR-012

**Disputed exported evidence** · [RISK-012](risk-register.md#risk-012)

| Property | Description |
| --- | --- |
| Threat ID | THR-012 |
| STRIDE category | Repudiation |
| Affected component | Export verification and review |
| Affected asset | A6, A7 · Published evidence and digests |
| Trust boundary | TB5, TB6 |
| Threat scenario | A holder replaces both an export and its adjacent checksum, then denies changing the evidence. |
| Preconditions | The reviewer has only the mutable directory and its checksum file. |
| Business impact | An audit cannot establish which report supported an access decision. |
| Existing controls | Unique run directories, private permissions and SHA256SUMS.txt detect accidental changes if the manifest remains trustworthy. |
| Proposed mitigation | Record the run ID and output digests in an independently controlled archive before release. Require verification at review. |
| Verification | Replace a synthetic export and its local checksum together. Require an archive mismatch and block review. Confirm the original passes. |
| Status | Open |

### THR-013

**Disclosure through console capture** · [RISK-013](risk-register.md#risk-013)

| Property | Description |
| --- | --- |
| Threat ID | THR-013 |
| STRIDE category | Information disclosure |
| Affected component | PowerShell caller and log collection |
| Affected asset | A6 · In-memory findings |
| Trust boundary | TB6 |
| Threat scenario | A wrapper serialises the returned report to a shared transcript or job log even with export disabled. |
| Preconditions | A caller captures full objects or prints findings to a broader audience. |
| Business impact | Access details become available outside the private reports directory. |
| Existing controls | Stage-level report errors limit failure details. The caller still receives the full object on success. |
| Proposed mitigation | Allow only an approved summary in operational logs. Restrict detailed evidence to a private review channel. |
| Verification | Use a unique synthetic employee marker. Confirm it is absent from captured success and failure logs but present in the authorised evidence. |
| Status | Open |

### THR-014

**Storage exhaustion across runs** · [RISK-014](risk-register.md#risk-014)

| Property | Description |
| --- | --- |
| Threat ID | THR-014 |
| STRIDE category | Denial of service |
| Affected component | Report retention and staging |
| Affected asset | A8 · Publication space |
| Trust boundary | TB5 |
| Threat scenario | Repeated exports fill storage and prevent publication of the next review. |
| Preconditions | Exports accumulate on a finite volume without quotas or expiry. |
| Business impact | Review evidence becomes unavailable and other jobs on the same volume may stall. |
| Existing controls | Exports are optional. Staging and cleanup reduce partial results. Successful run directories persist. |
| Proposed mitigation | Reserve capacity for staging, alert on low space and apply approved retention with audit holds. |
| Verification | Simulate a full volume in an isolated fixture. Require safe refusal, preservation of prior runs and successful recovery after simulated expiry. |
| Status | Open |

### THR-015

**Execution with excessive local privileges** · [RISK-015](risk-register.md#risk-015)

| Property | Description |
| --- | --- |
| Threat ID | THR-015 |
| STRIDE category | Elevation of privilege |
| Affected component | Script installation and runner account |
| Affected asset | A4 · Runner authority |
| Trust boundary | TB3 |
| Threat scenario | A lower-privileged maintainer can change an installed helper later executed by a more privileged runner. |
| Preconditions | Installation permissions allow edits and the runner has authority beyond assessment needs. |
| Business impact | The editor could act with the runner’s permissions and alter protected evidence or unrelated resources. |
| Existing controls | Helpers load relative to the installed script. Normal reporting performs no directory-service changes or remediation. |
| Proposed mitigation | Separate deployment from execution. Make installed code read-only to operators and run without directory administration or baseline write access. |
| Verification | Verify a test operator cannot edit installed helpers and the runner cannot write policies, baselines or simulated directory objects. Confirm private publication still works. |
| Status | Open |

### THR-016

**Misattributed directory identity** · [RISK-016](risk-register.md#risk-016)

| Property | Description |
| --- | --- |
| Threat ID | THR-016 |
| STRIDE category | Spoofing |
| Affected component | Employee ID join |
| Affected asset | A1, A5 · Identity binding |
| Trust boundary | TB1 |
| Threat scenario | A recycled employee ID links an old account’s grants to a new employee with the same identifier. |
| Preconditions | Both exports contain a locally valid ID but describe different subjects. |
| Business impact | Investigators may clear an orphaned account or request changes for the wrong person. |
| Existing controls | The importer rejects duplicate HR IDs. Reconciliation preserves unmatched directory IDs and normalises joins. |
| Proposed mitigation | Require a non-reusable subject identifier or an independently reviewed crosswalk with validity dates. Quarantine ambiguous links. |
| Verification | Provide a reused employee ID with two distinct synthetic subjects over time. Require review instead of a merged result. Accept a stable binding. |
| Status | Open |

### THR-017

**Malformed CSV hid an extra membership field** · [RISK-017](risk-register.md#risk-017) · SEC-026-001

| Property | Description |
| --- | --- |
| Threat ID | THR-017 |
| STRIDE category | Tampering |
| Affected component | Logical CSV record parsing |
| Affected asset | A1 · Membership evidence |
| Trust boundary | TB1 |
| Threat scenario | A third field containing an administrator group disappeared during conversion of a two-column record. |
| Preconditions | The malformed record preserved the expected row count. |
| Business impact | A privileged grant and associated SoD conflict could both be missed. |
| Existing controls | The importer parses quoted logical records and requires each record width to match the validated header. |
| Proposed mitigation | Retain width checks before projection and regression coverage for quoted delimiters. |
| Verification | RPT-027 rejects the extra field with no successful publication. A properly quoted comma must remain valid. |
| Status | Mitigated |

### THR-018

**Contradictory identity exception accepted** · [RISK-018](risk-register.md#risk-018) · SEC-026-002

| Property | Description |
| --- | --- |
| Threat ID | THR-018 |
| STRIDE category | Tampering |
| Affected component | Exception evidence validator |
| Affected asset | A5 · Offboarding evidence |
| Trust boundary | TB4 |
| Threat scenario | A detector labelled a terminated employee with privileged groups as having no group access. |
| Preconditions | A contradictory detector result reached aggregation with a lower severity and no investigation flag. |
| Business impact | A privileged account could escape urgent offboarding review. |
| Existing controls | The report verifies status, classification, memberships, privilege subset, severity and flags. The detector clones its group array. |
| Proposed mitigation | Preserve independent exception checks and the negative cases for substituted privilege evidence. |
| Verification | RPT-028 rejects a false no-access claim and inconsistent privilege evidence. Require a genuine retained privileged grant to remain Critical. |
| Status | Mitigated |

### THR-019

**Invalid conflict pair accepted** · [RISK-019](risk-register.md#risk-019) · SEC-026-003

| Property | Description |
| --- | --- |
| Threat ID | THR-019 |
| STRIDE category | Tampering |
| Affected component | SoD evidence validator |
| Affected asset | A5 · Conflict evidence |
| Trust boundary | TB4 |
| Threat scenario | Two blank or null entries passed as a conflicting pair because the array had length two. |
| Preconditions | A detector emitted malformed evidence for a known rule. |
| Business impact | Analysts could investigate an unsupported conflict and lose confidence in the report. |
| Existing controls | Two distinct nonblank strings must match the approved pair, observed memberships and rule severity. |
| Proposed mitigation | Retain pair validation and tests for identity, rule and severity mismatches. |
| Verification | RPT-029 rejects blank and null pairs separately with no published run. A valid observed pair must still appear once. |
| Status | Mitigated |

### THR-020

**Duplicate role mappings obscured entitlements** · [RISK-020](risk-register.md#risk-020) · SEC-026-004

| Property | Description |
| --- | --- |
| Threat ID | THR-020 |
| STRIDE category | Tampering |
| Affected component | Role policy ingestion |
| Affected asset | A2 · Expected access |
| Trust boundary | TB2 |
| Threat scenario | Repeated JSON role keys could hide one definition during conversion and change the expected group set. |
| Preconditions | An ambiguous role policy matched its baseline fingerprint. |
| Business impact | Excess access could appear legitimate for every employee mapped to the affected role. |
| Existing controls | The importer enumerates raw JSON properties and rejects equivalent decoded, trimmed, case-insensitive role names before insertion. |
| Proposed mitigation | Retain raw-property validation and the duplicate-key fixture with matching fingerprints. |
| Verification | RPT-030 rejects exact, escaped and normalised duplicates at source validation. A unique role map passes. |
| Status | Mitigated |
