# Group catalogue

## Purpose and ownership

[Import-GroupCatalog.ps1](../../scripts/Import-GroupCatalog.ps1) validates a directory group snapshot and indexes each group by ID and display name. It requires PowerShell 7.4 or later. The default [catalogue](../../data/group-catalog.json) is located relative to the script. Use `-Path` to select another trusted local file. The report supplies captured text through `-Json` so validation uses the same bytes that were fingerprinted.

`GroupId` identifies the group in the lab. `DisplayName` corresponds to group names in [role mappings](../../data/role-mappings.json) and the `GroupName` column in [memberships](../../data/memberships.csv). The team listed in `Owner` is assumed to confirm the group’s purpose and lifecycle status. The importer cannot verify ownership or approval.

## Validation and indexing

```mermaid
flowchart TD
    Read["Read and parse the catalogue"] --> Root{"Valid JSON and a nonempty array?"}
    Root -->|No| Stop["Stop without returning a catalogue"]
    Root -->|Yes| Entry{"Object with valid fields and values?"}
    Entry -->|No| Stop
    Entry -->|Yes| Trim["Trim ID, display name and owner"]
    Trim --> Unique{"Both ID and name unused?"}
    Unique -->|No| Stop
    Unique -->|Yes| Add["Append the record and index it by ID and name"]
    Add --> More{"More entries?"}
    More -->|Yes| Entry
    More -->|No| Return["Return Groups, ById and ByName"]
```

A validation error stops the import, even if earlier entries passed. Errors identify the failed check and, where available, the entry number without echoing untrusted field values.

| Requirements | Acceptance criteria |
| --- | --- |
| CAT-001–004 | The file exists, is readable and contains valid UTF-8 JSON with a nonempty array at the root. A UTF-8 byte order mark is accepted. |
| CAT-005–007, CAT-011–012 | Each entry is an object containing exactly `GroupId`, `DisplayName`, `Owner` and `Status`, each once, with the specified casing. All values are strings containing at least one non-whitespace character. |
| CAT-010 | `Status` is exactly `Active` or `Retired`, with no surrounding whitespace. |
| CAT-008–009, CAT-013–014 | IDs are unique and display names are unique after trimming and ordinal case-insensitive comparison. Both checks include retired groups in any file order. |

The importer enumerates decoded property names with `System.Text.Json.JsonDocument` before constructing each record. This prevents a repeated key from silently overwriting a value. For example, `GroupId` and `Gr\u006fupId` decode to the same key. Case variants also fail validation.

## Lookup behaviour

The importer returns one object. `Groups` retains file order. `ById` and `ByName` reference those same records. Building the two dictionaries takes one pass over the entries and enables average constant-time lookups. Treat the records as read-only to keep the indexes consistent.

Trimming preserves letter case and internal spaces. Both indexes use `OrdinalIgnoreCase`, consistent with [identity reconciliation](identity-reconciliation.md). Callers must trim incoming lookup keys.

```powershell
$catalog = & ./scripts/Import-GroupCatalog.ps1
$catalog.ById['grp-005'].Owner          # IT Operations
$name = ' SG-Legacy-Finance '
$catalog.ByName[$name.Trim()].Status   # Retired
```

See the [importer tests](../../tests/pester/integration/Import-GroupCatalog.Tests.ps1) for valid and rejected inputs. The [test coverage map](../testing/test-strategy.md#catalogue-and-policy-coverage) links catalogue, policy and reporting scenarios to their suites.

## Policy group references

[GroupPolicy.ps1](../../scripts/GroupPolicy.ps1) builds a read-only index of display names and lifecycle states from the validated catalogue. [Role mappings](identity-reconciliation.md), [SoD pairs](sod-rules.md) and [privileged groups](identity-exceptions.md) use display names. The lookup trims outer whitespace, compares names with `OrdinalIgnoreCase` and preserves policy spelling. It never falls back to a group ID. The [SoD business requirements](sod-coverage-matrix.md) use explicit catalogue IDs. The report uses the same captured catalogue to translate rule display names to those IDs.

```mermaid
flowchart TD
    C["Import the catalogue"] --> V{"Unique IDs and names, valid records?"}
    V -->|No| Stop["Stop the assessment"]
    V -->|Yes| Index["Index group statuses by name"]
    Index --> P{"Policy structure valid?"}
    P -->|No| Stop
    P -->|Yes| A{"Every reference resolves to one active group?"}
    A -->|No| Stop
    A -->|Yes| Use["Evaluate observed access"]
```

For example, `SG-IT-Admins` is active. `SG-Legacy-Finance` fails policy validation because it is retired. An active group can have zero members. The [policy reference tests](../../tests/pester/integration/PolicyGroupReferences.Tests.ps1) explicitly expand the test scope beyond the five operational groups and verify that the first grant of `SG-Finance-Directors` triggers a synthetic conflict when paired with `SG-Finance-Officers`. A name absent from the catalogue stops policy validation. In directory data, [reconciliation](identity-reconciliation.md#unknown-observed-groups) retains that grant in both `ActualGroups` and `UnknownObservedGroups`. A retired name stays in `ActualGroups` as a known, unapproved grant.

## Security and analyst decisions

A successful lookup confirms that a group is listed. An `Active` status alone grants no access. A validation failure stops the run without issuing an access finding or changing memberships. Ask the policy and directory owners to verify the group and approve corrections before rerunning the assessment.

Keep retired entries in the snapshot to reserve their IDs and names. The importer reports reuse as a duplicate ID (CAT-008) or name (CAT-009). It cannot detect reuse after an entry is removed because it has no catalogue history. For `GRP-007`, hold new grants and ask Finance to investigate remaining `SG-Legacy-Finance` assignments before approving changes.
