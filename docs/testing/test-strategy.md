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

The [runner](../../tests/Invoke-IdentityTests.ps1) resolves the suite relative to its own location. Its default scope is [tests/pester](../../tests/pester), including open security regressions. The earlier standalone harnesses remain under `tests/` for comparison. Point Pester at `tests/pester` to avoid running the old scripts during discovery.

For interactive investigation, use the same pinned version and choose a scope.

```powershell
Import-Module Pester -RequiredVersion 6.3.0 -ErrorAction Stop
Invoke-Pester -Path ./tests/pester -Output Detailed
Invoke-Pester -Path ./tests/pester/integration -Output Detailed
Invoke-Pester -Path ./tests/pester -TagFilter SecurityRegression -Output Detailed
Invoke-Pester -Path ./tests/pester -ExcludeTagFilter SecurityRegression -Output Detailed
```

The exclusion filter helps isolate unexpected breakage while working on known defects. A passing filtered run leaves those defects unassessed. Use the full suite for release decisions. Use `-TagFilter Unit`, `Integration`, `Negative` or `Regression` to select tests by purpose. The integration directory also holds isolated CSV projection tests, and the environment file contains process-level runner checks, so directory and tag counts can differ.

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
| RPT-028 | SEC-026-002 · High | A detector claims `TERMINATED_NO_GROUP_ACCESS` while reporting a retained group. | Reject the contradiction between the classification and observed evidence. |
| RPT-029 | SEC-026-003 · Medium | A detector supplies two blank or null conflict group entries. | Reject unusable group evidence even though the array has two elements. |

The initial three defect categories produce four regression cases because RPT-029 checks blank and null values separately. All four cases should remain visible in the full suite while the defects are open.

SEC-026-004 concerns duplicate role mapping properties in a policy with a matching fingerprint. Its correction is deferred. Track this separately from duplicate properties in SoD rules. Policy approval alone cannot establish unambiguous parsing.

For each correction, first confirm that the failing case reached the intended fault. A setup exception is a different failure. Retain the same assertion, apply the correction, rerun the regression filter and then run the full suite. Record the before-and-after results without including sensitive reports in logs.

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

### First measured run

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

These measurements exclude code executed only through the copied paths, including deliberate detector faults. Windows ACL creation also remains unverified on macOS. The four failures all published a report inside a disposable fixture when the required outcome was rejection. The 80% target is advisory. A security failure still produces a non-zero exit code.

Use 80% measurable coverage as an initial learning target. Separately account for every identified critical decision, all documented rejection cases and the three regression categories above. A high percentage cannot establish the correctness of the policy or replace a failing regression. Extracting reusable functions for decisions such as severity precedence would let tests supply synthetic arguments directly while instrumenting the actual source file.

For Pester's execution options, see the [Invoke-Pester reference](https://pester.dev/docs/commands/Invoke-Pester), [configuration guide](https://pester.dev/docs/usage/configuration) and [code coverage guide](https://pester.dev/docs/usage/code-coverage).
