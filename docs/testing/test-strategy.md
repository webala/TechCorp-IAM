# Identity security test strategy

The suite checks whether the IAM pipeline reaches the right security decision **and** whether it stops when the evidence is unreliable. For example, a membership row can contain an extra field while the employee and membership counts still match their baseline. A report that silently drops the extra group could hide both a privileged grant and a separation of duties violation.

## Run the suite

Use PowerShell 7.4 or later with **Pester 6.3.0**. The [environment checks](../../tests/pester/Environment.Tests.ps1) document both requirements. Run the following commands from the repository root. Each line is a separate invocation.

```powershell
./tests/Invoke-IdentityTests.ps1
./tests/Invoke-IdentityTests.ps1 -RegressionOnly
./tests/Invoke-IdentityTests.ps1 -Coverage
./tests/Invoke-IdentityTests.ps1 -ExportResults
```

The [runner](../../tests/Invoke-IdentityTests.ps1) resolves the suite relative to its own location. Its default scope is [tests/pester](../../tests/pester), including the security regressions. The earlier standalone harnesses remain under `tests/` for comparison. Point Pester at `tests/pester` to avoid running the old scripts during discovery.

For interactive investigation, use the same pinned version and choose a scope.

```powershell
Import-Module Pester -RequiredVersion 6.3.0 -ErrorAction Stop
Invoke-Pester -Path ./tests/pester -Output Detailed
Invoke-Pester -Path ./tests/pester/integration -Output Detailed
Invoke-Pester -Path ./tests/pester -TagFilter SecurityRegression -Output Detailed
Invoke-Pester -Path ./tests/pester -ExcludeTagFilter SecurityRegression -Output Detailed
```

Use the exclusion filter only to diagnose whether a failure also affects other controls. Use the full suite for release decisions. Use `-TagFilter Unit`, `Integration`, `Negative` or `Regression` to select tests by purpose. The integration directory also holds isolated CSV projection tests, and the environment file contains process-level runner checks, so directory and tag counts can differ.

## Test boundaries

```mermaid
flowchart TD
    R["Select suite and verify Pester version"] --> D{"Tests discovered successfully?"}
    D -->|No| Stop["Unsuccessful run"]
    D -->|Yes| T["Create a fresh synthetic fixture in TestDrive"]
    T --> I["Set up records, policies and baseline"]
    I --> X["Run the selected control or pipeline"]
    X --> A{"Expected decision and filesystem state?"}
    A -->|No| Stop
    A -->|Yes| P["Record a passing case"]
    P --> S{"All selected tests completed successfully?"}
    S -->|No| Stop
    S -->|Yes| OK["Successful run"]
```

Pester manages the lifetime of [TestDrive](https://pester.dev/docs/usage/testdrive). Tests in the same block can share files. Each case that changes inputs therefore starts with its own synthetic project. A report written by one case must never satisfy another case's assertion. Use the physical `$TestDrive` path for .NET filesystem calls.

The suite controls where inputs come from and where outputs can go.

| Path through the application | Isolation mechanism |
| --- | --- |
| Import and reconciliation | `-SourceText` supplies synthetic file contents in memory. |
| Exception and conflict detectors | `-Snapshot` supplies the synthetic reconciliation results and policy data. |
| Report generation and export | `-ProjectRoot` points data and report operations to the fixture. The implementation still executes from the original script directory. |
| File-only behaviour and injected detector faults | Disposable script copies execute inside the fixture. Only the copies may be altered. |

Treat `-ProjectRoot` as a trusted absolute path chosen by the test harness. It relocates both `data/` and `reports/`, including the baseline. Continue to protect the baseline independently. The runner never accepts executable code from that path. ROOT-001 places throwing scripts in the fixture to verify that the report still uses the installed implementation.

The [fixture helpers](../../tests/helpers/IdentityTestFixtures.ps1) separate test setup from the control under test.

| Helper | Responsibility |
| --- | --- |
| `New-IdentityTestFixture` | Create a fresh project inside the test drive. |
| [New-TestGroupCatalogJson](../../tests/helpers/TestGroupCatalog.ps1) | Define active and retired groups independently of the policies and observed memberships. |
| `Set-TestEmployees` | Supply synthetic HR records, roles and employment statuses. |
| `Set-TestMemberships` | Supply observed directory group assignments. |
| `Set-TestRoleMappings` | Define the expected groups for each business role. |
| `Set-TestConflictRules` | Define prohibited group pairs and severities. |
| `Set-TestPrivilegedGroups` | Specify which groups raise the impact of retained access. |
| `Set-TestReportBaseline` | Establish expected row counts and policy fingerprints for the fixture. |

When testing an unauthorised policy change, establish the baseline **before** changing the policy. When testing a policy parser, use a matching test fingerprint so a hash mismatch cannot mask a parsing defect. Keep deliberate detector faults inside disposable script copies. Never change the repository's data, scripts or existing reports to prepare a test. No test needs Microsoft Entra credentials or a network connection.

## What the tests prove

Unit tests check one decision or helper in isolation. Integration tests follow data through connected components. Negative tests require unsafe inputs or failed controls to stop processing. Security regressions preserve a specific previously observed failure. These categories overlap. For example, an invalid policy test can exercise the complete reporting pipeline.

| Component | Main checks |
| --- | --- |
| [Ingestion](../../tests/pester/integration/Import-IdentityData.Tests.ps1) | Required fields, unique identifiers, role policy shape, explicit empty roles and array preservation. |
| [Reconciliation](../../tests/pester/integration/Compare-IdentityAccess.Tests.ps1) | Missing, excess and matched groups, skipped comparisons, case and whitespace handling, membership deduplication and directory-only IDs. |
| [Identity exceptions](../../tests/pester/integration/Find-IdentityExceptions.Tests.ps1) | Classification, privileged risk, investigation flags and read-only behaviour. |
| [Access conflicts](../../tests/pester/integration/Find-AccessConflicts.Tests.ps1) | Rule validation, unordered pair uniqueness, detection across identity states and agreement with a full scan. |
| [Reporting](../../tests/pester/integration/New-IdentitySecurityReport.Tests.ps1) | Stable IDs, one reconciliation per snapshot, risk aggregation, incomplete controls, baseline integrity and empty populations. |
| [Export](../../tests/pester/integration/Export-IdentityReport.Tests.ps1) | Typed JSON, spreadsheet-safe CSV, checksums, preservation of prior runs and cleanup after failed publication. |

The [reporting design](../architecture/security-reporting.md) explains why one person can have several findings. An identity with a Critical excess grant and a Critical conflict contributes two Critical findings but only one Critical identity. Similarly, a run with zero eligible employees has an undefined compliance rate. A valid run with no findings still needs a complete assessment.

## Security regressions

The [security regression tests](../../tests/pester/regression/SecurityRegressions.Tests.ps1) assert the required secure behaviour. A successful publication of invalid evidence must fail the test. For a rejection to count as safe, check that no successful report escapes and no output directory is published.

| Test | Finding | Isolated fault | Required outcome |
| --- | --- | --- | --- |
| RPT-027 | SEC-026-001 · High | A two-column membership export has a third field containing an administrator group. The row count stays unchanged. | Reject the malformed record before CSV conversion can discard the field. Preserve support for valid quoted commas. |
| RPT-028 | SEC-026-002 · High | A detector claims `TERMINATED_NO_GROUP_ACCESS` while reporting a retained group. | Verify the classification, status, memberships and privileged subset against the snapshot. Check the resulting severity and investigation flag. |
| RPT-029 | SEC-026-003 · Medium | A detector supplies two blank or null conflict group entries. | Require two distinct observed group names and check both the pair and severity against the rule ID. |
| RPT-030 | SEC-026-004 · High | The role policy contains a repeated key and the test baseline matches that policy. | Reject exact, JSON-escaped and case- or whitespace-equivalent duplicates. |

### How the failures were reproduced

The original three defect categories produced four failures because RPT-029 checks blank and null entries separately. Before the fixes, each of those four cases published one run directory when the safe result was zero. The unchanged control fixture first returned nine findings, including two Critical identities. This established that a valid run could complete before injecting each fault.

RPT-027 preserves the source row count while changing one membership record. The [ingestion checks](../architecture/identity-reconciliation.md#why-record-width-matters) must detect the unexpected field before it disappears. RPT-028 and RPT-029 replace detector entry points only in a disposable copy. Each wrapper runs the original detection logic, then alters a returned finding. The [report checks](../architecture/security-reporting.md#evidence-checks-before-publication) must reject the inconsistent evidence during finding validation. A missing script, an unrelated exception or a baseline error cannot satisfy those detector tests.

The expanded tests include an in-place change to an exception's group array. If a detector shares this array with the reconciliation record, the change can corrupt the very evidence used to check it. Another case changes both the detector's privilege list and the corresponding severity. The report must reject the substituted policy even when the two outputs agree. A separate SoD case assigns a valid pair to the wrong identity. This isolates a membership discrepancy even though the rule and group names are valid.

RPT-030 writes duplicate role properties as raw JSON so the test harness preserves both definitions. The fixture then records a matching policy fingerprint. This ensures the [role parser](../architecture/identity-reconciliation.md#why-role-names-must-be-unique) has to detect the duplicate. A baseline mismatch would stop the run too early to exercise that check.

For each correction, first confirm that the failing case reached the intended fault. A setup exception is a different failure. Retain the same assertion, apply the correction, rerun the regression filter and then run the full suite. Record the before-and-after results without including sensitive reports in logs.

### Catalogue and policy coverage

The 39 identifiers below appear in Pester result names. A parameterised test can produce multiple results for one ID. The `CAT-T` IDs identify test scenarios, while codes such as `CAT-009` identify [catalogue validation requirements](../architecture/group-catalog.md). **RPT-040 remains reserved for detector isolation.**

| Test IDs | Checks in ID order | Suite |
| --- | --- | --- |
| CAT-T01–05 | Accept valid data. Reject an empty array, malformed JSON, a missing field and a blank group ID. | [Catalogue](../../tests/pester/integration/Import-GroupCatalog.Tests.ps1) |
| CAT-T06–09 | Reject duplicate IDs, duplicate display names and names differing only in case or outer whitespace. | Catalogue |
| CAT-T10–13 | Reject unsupported status, an extra property, a repeated JSON key and a non-string value. | Catalogue |
| CAT-T14–15 | Retain retired groups in both indexes and reject reuse of a retired name. | Catalogue |
| POL-T01 | Accept valid policies and complete the report. | [Report order](../../tests/pester/regression/ReportPolicyOrder.Tests.ps1) |
| POL-T02–04, POL-T05–07 | Reject unknown names, then retired names. Each trio covers role mappings, privileged groups and SoD rules in that order. | [References](../../tests/pester/integration/PolicyGroupReferences.Tests.ps1) |
| POL-T08 | Accept an active group with no members and detect the first conflicting grant. | References |
| POL-T09–10 | Reject invalid references in an unused role and an unmatched SoD rule. | Report order |
| POL-T11 | Reject unsupported SoD properties. | [SoD fields](../../tests/pester/regression/SoDProperties.Tests.ps1) |
| POL-T12 | Resolve valid names across case and whitespace variations. | References |
| POL-T13–14 | Preserve and flag unknown and retired observed grants respectively. | [Observed groups](../../tests/pester/regression/UnknownObservedGroups.Tests.ps1) |
| RPT-041–042 | Confirm a Critical conflict and Critical excess grant for synthetic employee `EMP006`. Reject misspellings that could suppress the conflict or lower severity. | Report order |
| RPT-043 | Reject `Enabled: false` even with a matching fingerprint. | SoD fields |
| RPT-044–045 | Reject an unapproved catalogue change before parsing. Reject duplicate names even when the catalogue hash matches. | Report order |
| RPT-046–047 | Reject an invalid reference with a matching fingerprint and a catalogue change during assessment. | References |
| RPT-048 | Stop before parsing if the catalogue is missing. | Report order |
| RPT-049 | A blank group in any policy must leave no report object or files in JSON, CSV or combined export mode. | References |
| RPT-050 | A single unknown grant alongside approved access must produce one High excess finding and zero compliant employees in the one-person fixture. | Observed groups |

For the [report integrity and correctness checks](../architecture/security-reporting.md#policy-integrity-and-correctness), only the disposable fixture baseline changes. The rejection helper checks the expected failure stage, an empty output pipeline and an empty reports directory including hidden files.

### Policy group references

The [policy tests](../../tests/pester/integration/PolicyGroupReferences.Tests.ps1) use a catalogue defined independently of the policies. The first run failed 26 of 27 checks. The valid mixed-case control passed. The tests exercise unknown and retired names, duplicate catalogue names, unused roles and both sides of conflict pairs. Matching fixture fingerprints let invalid policies reach the reference checks. A rejected report must publish nothing.

Additional checks cover the first grant to an active group, the read-only detector index and a changed catalogue after capture. Together they verify that a report imports the catalogue once, checks references without relying on current membership and rechecks the source before publication.

### Detector input isolation

The [isolation suite](../../tests/pester/regression/DetectorIsolation.Tests.ps1) exercises [THR-001](../security/threat-model.md#thr-001) through the report entry point in a disposable project. If a detector returns evidence that contradicts the reference, the report must stop at finding validation and publish nothing. If a local edit leaves the returned evidence valid, the next detector and the report must still see the original data.

| Test | Synthetic case | Required observation |
| --- | --- | --- |
| RPT-031 | Clear the observed groups of `EMP004` before exception classification. | Reject the false no-access finding. |
| RPT-032 | Set compliance to true and clear excess access for `EMP006` in the conflict input. | Retain two compliant and four non-compliant employees, 33.33% compliance and the excess grant. |
| RPT-033 | Replace a nested membership of `EMP004` in the conflict input after detection. | Retain `SG-IT-Admins` and the Critical exception. |
| RPT-034 | Edit the exception input after classification and inspect the conflict input. | The second detector sees the original grant. All nine findings remain, including two conflicts. |
| RPT-035 | Substitute administrator access for the directory-only finance grant of `EMP009` before classification. | Reject the incorrect orphan evidence. |
| RPT-036 | Attempt to replace a source fingerprint in either detector if the map is present. | All eight report fingerprints match the original fixture files. |
| RPT-037 | Run both normal detectors. | Match all nine expected finding IDs. |
| RPT-038 | Count completed comparisons during a combined JSON and CSV export. | Exactly one reconciliation completes and all nine findings remain. |
| RPT-039 | Inspect both [input contracts](../architecture/security-reporting.md#detector-inputs-and-ownership). | Match the exact allowed fields, two unresolved employees for exceptions, eight employees for conflicts and one directory-only identity for each. |

Before the change, the first regression run with RPT-031 through RPT-038 had 26 passes and six failures. RPT-031 and RPT-035 each published an invalid run. RPT-032 counted three compliant employees. RPT-033, RPT-034 and RPT-036 stopped during finding validation, conflict detection and source hash verification respectively. RPT-037 and RPT-038 already passed and serve as compatibility checks.

Adding RPT-039 before implementation brought the result to 26 passes and seven failures. After isolating the inputs, all 33 security regressions passed under PowerShell 7.6.6 and Pester 6.3.0. The full suite passed all 193 tests with no failures, skips or unexecuted cases and exit code 0. The coverage figures below belong to earlier revisions.

A separate in-memory check of the projection helpers used 10,000 synthetic employees, 30,000 observed memberships, 1,000 unresolved records and one directory-only ID. Changes to projected identity, reason and membership data left the reference intact. This check exercised isolation at that size. It did not measure peak memory or end-to-end report throughput.

### SoD business decisions and completeness

RPT-051 through RPT-054 remain reserved. The [coverage matrix](../architecture/sod-coverage-matrix.md) maps ten decisions to nine rules. The synthetic default fixture also has a Reader role, so its six groups require fifteen decisions. [Synthetic requirements](../../tests/helpers/TestGroupCatalog.ps1) are specified independently of the rule file. Updating a fixture hash never generates or revises a decision. A separate read-only contract test uses the checked-in lab policy files with ten synthetic pair assignments and five singletons. It checks the exact rule IDs and severities without reading HR or directory exports.

| Tests | Verification |
| --- | --- |
| [REQ-T01–T16](../../tests/pester/integration/SoDPolicyCompleteness.Tests.ps1) | Check the schema, decoded keys, decision IDs and unordered pairs, active group references, rationale, owner, severity and scope of all mapped roles. |
| [COV-T01–T12](../../tests/pester/integration/SoDPolicyCompleteness.Tests.ps1) | Check all six discrepancy types, both severity directions, order independence, unassigned groups and simultaneous errors. |
| [RPT-055–064](../../tests/pester/regression/SoDReporting.Tests.ps1) | Verify exact manager conflicts across eligibility states, including overlapping grants and missing officer access. DEC-003 and DEC-004 cover the additional procurement restrictions. |
| [RPT-065–074](../../tests/pester/regression/SoDReporting.Tests.ps1) | Block unsafe publication after rule changes, pending decisions, altered or missing requirements, and absent or contradictory validator evidence. Preserve nine findings and verified metadata for a complete assessment. |

The [order tests](../../tests/pester/regression/ReportPolicyOrder.Tests.ps1) require one completeness call before reconciliation. A missing prohibition stops the run there. When a fixture replaces requirements on disk during catalogue import, the report validates the captured decisions and both detectors run. The final source hash check prevents publication.

## Automation and evidence

Launch the runner in a dedicated process for CI.

```powershell
pwsh -NoProfile -NonInteractive -File ./tests/Invoke-IdentityTests.ps1 -Coverage -ExportResults
```

Treat a non-zero exit status as a failed check. Discovery errors, setup failures and a run with no discovered tests cannot establish a pass. Inspect the structured Pester result when diagnosing a failure.

```powershell
$result = Invoke-Pester -Path ./tests/pester -PassThru -Output Detailed
$result | Select-Object TotalCount, PassedCount, FailedCount, SkippedCount,
    FailedBlocksCount, FailedContainersCount, Duration
```

The runner can produce NUnit XML at `test-results/results.xml` and JaCoCo XML at `test-results/coverage.xml`. These files describe test execution. Keep them separate from IAM report evidence. Restrict access to CI artefacts because test output can expose paths, failure details and synthetic identifiers.

Exit code 0 requires at least one selected test and all selected tests passing. Code 1 signals an unsuccessful Pester result, including a failed container or block. Code 2 signals that the runner caught an execution or configuration error. Pester includes excluded tests in `NotRunCount`, so inspect `ShouldRun` when calculating the selected count. Process tests in [Environment.Tests.ps1](../../tests/pester/Environment.Tests.ps1) exercise these decisions against temporary suites, including a passing filtered run, empty discovery, failing setup and a discovery exception.

## Interpreting coverage

Coverage depends on the source paths that Pester instruments. An executed file in a temporary fixture and the original file in `scripts/` have different paths even when their bytes match. Inspect the files and covered statements in the XML before drawing conclusions. A passing integration test can exercise a copied script without recording any hits against the original path.

### Verification after the evidence validation fixes

The original four failures now pass under the same publication assertions. Before the fixes, a focused run of the expanded ingestion and regression cases produced 27 failures. A further test reproduced an incorrect publication after a detector substituted its own privilege list. All 52 of these focused cases now pass.

| Check | Result |
| --- | --- |
| Security regressions | 24 passed, including 1 malformed CSV, 12 exception, 8 SoD and 3 duplicate role cases |
| Full suite | 184 passed, 0 failed, 0 skipped, exit code 0 |
| Commands covered | 694 of 784 (88.52%) across six scripts |
| Lines covered | 541 of 572 (94.58%) |

The tests ran under PowerShell 7.6.6 and Pester 6.3.0 on macOS. The detector fault tests still run copied scripts in `TestDrive`. The duplicate role cases also run the installed report against an isolated data directory through `-ProjectRoot`, so the present regression filter can record hits against original files. The earlier zero-hit experiment below describes the original four copy-only cases.

### Historical baseline before the security fixes

With PowerShell 7.6.6 and Pester 6.3.0 on macOS, all 156 cases had distinct names in NUnit XML. There were no skipped tests, setup failures or discovery failures.

| Scope | Selected | Passed | Failed |
| --- | ---: | ---: | ---: |
| Full suite | 156 | 152 | 4 |
| Integration directory | 141 | 141 | 0 |
| Excluding `SecurityRegression` | 152 | 152 | 0 |
| `SecurityRegression` only | 4 | 0 | 4 |

Two runs used the same six source files under `scripts/*.ps1`. Running only the four regressions with `-RegressionOnly -Coverage` exercised temporary copies and recorded **0 of 663 commands** in the originals. The full suite recorded **600 of 663 commands (90.50%)** and **466 of 490 lines (95.10%)** in JaCoCo. The copy-only run also demonstrates why a coverage file alone cannot establish whether a security scenario ran. Running with `-Coverage` again replaces the previous coverage XML.

| Instrumented file | Commands hit / measured | Lines hit / measured |
| --- | ---: | ---: |
| Import-IdentityData.ps1 | 51 / 57 | 36 / 39 |
| Compare-IdentityAccess.ps1 | 80 / 80 | 68 / 68 |
| Find-IdentityExceptions.ps1 | 66 / 75 | 52 / 58 |
| Find-AccessConflicts.ps1 | 114 / 122 | 82 / 87 |
| New-IdentitySecurityReport.ps1 | 217 / 246 | 176 / 181 |
| Export-IdentityReport.ps1 | 72 / 83 | 52 / 57 |

These historical measurements exclude code executed only through the copied paths, including deliberate detector faults. Windows ACL creation also remains unverified on macOS. A security failure still produces a non-zero exit code.

Use 80% measurable coverage as an initial learning target. Separately account for every identified critical decision, all documented rejection cases and each regression category above. A high percentage cannot establish the correctness of the policy or replace a failing regression. Extracting reusable functions for decisions such as severity precedence would let tests supply synthetic arguments directly while instrumenting the actual source file.

For Pester's execution options, see the [Invoke-Pester reference](https://pester.dev/docs/commands/Invoke-Pester), [configuration guide](https://pester.dev/docs/usage/configuration) and [code coverage guide](https://pester.dev/docs/usage/code-coverage).
