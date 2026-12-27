| Employee ID | Expected groups | Actual groups | Finding | Recommended action |
|---|---|---|---|---|
| EMP001 | SG-Finance-Officers | SG-Finance-Officers, SG-Procurement-Officers | EXCESS_ACCESS, SOD_VIOLATION | Remove procurement officers group from this user|
| EMP002 | SG-Procurement-Officer | SG-Procurement-Officers | COMPLIANT | No action needed |
| EMP003 | SG-Finance-Managers, SG-Finance-Officers | SG-Finance-Managers| MISSING_ACCESS | Add group finance managers to user|
| EMP004 | None | SG-IT-Admins | TERMINATED_WITH_ACCESS | Withdraw access |
| EMP005 | SG-Auditors | SG-Auditors | COMPLIANT | No action needed |
| EMP006 | SG-Finance-Officers | SG-Finance-Officers, SG-IT-Admins| EXCESS_ACCESS | Remove IT Admins group from user |
| EMP007 | SG-Procurement-Officers | None | MISSING_ACCESS | Grant user procurement officers group |
| EMP008 | UNKNOWN | None | UNKNOWN_ROLE | Need clarification on this role|
| EMP009 | None | SG-Finance-Officers| ORPHANED_IDENTITY | Remove the entitlement from user |

Questions:
1. Why should we use EmployeeId instead of an employee's name or email address as our identity matching key?

- EmployeeID is unique while name or email could be duplicate

2. What should happen when an employee exists in the directory but has no corresponding HR record?

- Account should be flagged and suspended. Then we need to check access logs to see what actions the account has performed
3. Should an unknown job role automatically result in all existing permissions being removed?

- Yes. Job roles and their permissions need to be well defined

4. Which discrepancy in this dataset represents the greatest security risk, and why?

- EMP-001 has bot procurement officers and finance officers groups meaning they could generate a PO and pay for it with the same account raising SOD concerns

5. What could go wrong if our reconciliation tool automatically remediated every discrepancy?

- Some valid access might be lost