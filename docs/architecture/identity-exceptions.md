# Identity exception detection

## Purpose

[Role reconciliation](identity-reconciliation.md) answers whether an active employee has the groups required by a recognised role. A former employee could still hold every group listed for their old job. A role comparison alone would miss the offboarding risk. An unmapped role or an absent HR record also leaves the approved access unknown.

[Find-IdentityExceptions.ps1](../../scripts/Find-IdentityExceptions.ps1) reports these conditions for human review. It preserves observed memberships even when the engine cannot determine compliance.

## How findings are produced

```mermaid
flowchart TD
    C["Reconcile once and obtain the group index"] -->|Input validation fails| Stop["Stop with an error"]
    C -->|Success| V{"Valid privileged policy with only active catalogue names?"}
    P["Read privileged-groups.json"] --> V
    V -->|No| Stop
    V -->|Yes| Process["Classify unresolved and directory-only records"]
    Process -->|HR records| H{"IsCompliant is null?"}
    H -->|No| Skip["Keep in reconciliation results only"]
    H -->|Yes| R["Review status or role finding"]
    Process -->|DirectoryOnly output| O["Flag orphaned identity"]
    R --> G["Match observed groups against privileged policy"]
    O --> G
    G --> F["Return severity, evidence and recommended action"]
```

The diagram shows a standalone run. The detector calls [Compare-IdentityAccess.ps1](../../scripts/Compare-IdentityAccess.ps1) once with `-DirectoryOnly` to collect unmatched IDs separately. During [security reporting](security-reporting.md#detector-inputs-and-ownership), `-Snapshot` supplies independent records for unresolved employees and directory-only identities, plus the privileged group policy and read-only `GroupIndex`. The detector skips the comparison call. Employees with completed comparisons stay outside the exception report. Ordinary missing and excess access remain visible in reconciliation.

## Exception classification

| Exception | Description | Severity | Recommended response |
| --- | --- | --- | --- |
| `TERMINATED_WITH_ACCESS` | HR marks the employee terminated and at least one group remains. | Critical with a privileged group, otherwise High | Initiate an urgent offboarding review. |
| `ORPHANED_IDENTITY` | A directory membership references an employee ID absent from the current HR export. | Critical with a privileged group, otherwise High | Investigate ownership and verify HR export completeness. |
| `UNKNOWN_ROLE` | An active employee's role has no approved mapping. | Medium | Confirm the role with HR and the mapping with the access owner. |
| `INVALID_STATUS` | A populated status is unrecognised after normalisation. | High | Verify employment status with HR before deciding on access. |
| `TERMINATED_NO_GROUP_ACCESS` | HR marks the employee terminated and the snapshot shows no group memberships. | Informational | Record the observation in the offboarding review. |

The engine checks status before role. It sends terminated employees for `PENDING_TERMINATION_REVIEW`, which the detector splits by membership count. A blank required status fails [import validation](../../scripts/Import-IdentityData.ps1). An unfamiliar value such as `Unverified` reaches the detector.

Retained access after termination and access without a confirmed HR owner warrant high priority. Privileged membership increases the potential impact of both. An invalid status could conceal a termination, while an unknown role leaves the employee's active status established. Only the informational finding sets `RequiresInvestigation` to `false`.

## Privileged access

The lab defines privileged groups in [privileged-groups.json](../../data/privileged-groups.json). Its current entry is `SG-IT-Admins`. The separate file lets access owners review and update the list without changing detection code. Missing, unreadable or malformed policy files, empty lists and invalid entries stop the report before classification.

Every configured name must resolve to one active [catalogue entry](group-catalog.md#policy-group-references), even when no identity currently holds it. An invalid name could otherwise hide a Critical exposure. The detector trims names and uses an ordinal, case-insensitive hash set. `PrivilegedGroups` contains the matching subset of `ActualGroups` with the observed spelling. An unknown role remains Medium and an invalid status remains High even if privileged groups appear in the evidence.

This model depends on a current list of group names. A renamed group can escape classification. The detector cannot infer nested memberships, direct application grants, active sessions or whether an account can sign in. An empty membership list alone cannot confirm successful offboarding.

## Synthetic lab results

Run the report from the repository root in PowerShell 7.4 or later.

```powershell
$exceptions = @(./scripts/Find-IdentityExceptions.ps1)
$exceptions | Select-Object EmployeeId, Finding, Severity, ActualGroups, PrivilegedGroups
```

| Employee ID | Finding | Severity | Evidence |
| --- | --- | --- | --- |
| `EMP004` | `TERMINATED_WITH_ACCESS` | Critical | Terminated, retains `SG-IT-Admins`. |
| `EMP008` | `UNKNOWN_ROLE` | Medium | Active, no observed groups, approved access unknown. |
| `EMP009` | `ORPHANED_IDENTITY` | High | Retains `SG-Finance-Officers`. Employment status is `$null`. |

The [exception tests](../../tests/Find-IdentityExceptions.Tests.ps1) include all seven severity cases, invalid policy handling and checks for changes to synthetic input files.

## Analyst investigation and remediation

The following steps are manual. Each finding includes a `RecommendedAction`. The detector always sets `RemediationPerformed` to `false`. It has no independent way to confirm HR decisions, account ownership or the full scope of a user's access.

1. **Verify the evidence.** Match the employee ID and export scope with HR and the directory owner. For an orphan, check for a partial export, an incorrect identifier or a separately managed account. A valid but truncated HR file can create many false orphan findings.
2. **Resolve uncertain records.** Ask HR to correct an invalid status or confirm an unknown role. Have the application owner confirm the approved groups. Rerun reconciliation after corrections.
3. **Investigate retained access.** For a terminated employee, confirm the effective termination time. Involve security promptly for privileged exposure, unexplained ownership or activity after termination. Review sign-in and administrative logs for the affected period.
4. **Approve and verify changes.** Obtain the required access removal approval before an authorised operator changes entitlements. For both termination outcomes, confirm account disablement, session revocation and application access removal with the relevant owners. Record evidence from fresh exports and owner checks before closing the review.

Automatic removal based on a stale HR record or an incomplete export could lock out active employees or disrupt a service account. Keep findings restricted to authorised reviewers because employee IDs and group memberships reveal access relationships.
