# Access Control Matrix TechCorp

| Permission | Procurement | Finance | Finance Manager | Auditor | IT Admin |
|---|---|---|---|---|---|
| Create purchase orders | Allow | Deny | Deny | Deny | Deny |
| View purchase orders | Conditional | Conditional | Conditional | Conditional | Deny |
| Modify purchase orders | Clarify | Deny | Deny | Deny | Deny |
| View invoices | Clarify | Allow | Allow | Allow | Deny |
| Approve payments | Deny | Conditional | Conditional | Deny | Deny |
| Approve high-value payments | Deny | Deny | Conditional | Deny | Deny |
| View financial reports | Deny | Deny | Allow | Allow | Deny |
| View audit logs | Deny | Deny | Deny | Allow | Deny |
| Manage user accounts | Deny | Deny | Deny | Deny | Allow |
| Assign roles | Deny | Deny | Deny | Deny | Conditional |
| Modify system configuration | Deny | Deny | Deny | Deny | Allow |
| Delete audit logs | Deny | Deny | Deny | Deny | Deny |



## Conditional permissions

### Finance can approve payments
- Finance officers can approve payments provided they are not high value payments. That is payments above $10000

### IT Admin can assign roles
- They can assign roles provided approval from Human resources. HR request role assignment and IT admin assigns the role
- They cannot assign roles to themselves
- Privileged assignments are review by the business administrator

### Approve payments and Approve high-value payments
The following will nedd to be considered. Information such as:
- The authenticated employee's immutable identity.
- The original purchase order creator.
- The relationship between the invoice and purchase order.
- The payment amount.
- The user's current permissions.
- What did the employee do in the previous transaction

### View purchase order
| Question | Currently defined? |
|---|---|
| Must the employee and purchase order belong to the same department? | No |
| Must they belong to the same country? | No |
| Can auditors access multiple regions? | No |
| What happens when department information is missing? | No |
| Do these restrictions also apply to invoices and reports? | No |


## Clarifications

### View invoices
- Are procurement officers required to view generated invoices to perform theri task?

### Modify purchase orders
- Can the PO be modified after it has been submitted
- Should we only block modification for approved POs

## Separation of Duties
- A procurement officer creates a PO and is transfered to finance, they should not be able to approve the PO

## Security considerations
- Employment status should be checked before checking the role, this way, terminated employees will not be able to perform any ations even if they have an active session
- An IT administrator cannot assign themselves any role


### Authorization test cases

| Test ID | Scenario | Expected decision | Justification |
|---|---|---|---|
| IAM-001 | Finance officer approves a $5,000 payment for a purchase order they created | Payment needs approval by business administrator or manager | Historical Separation of duties |
| IAM-002 | IT administrator assigns themselves Finance Manager | Assignmend declined | IT cannot assign a role to themselves. Assignment ofsuch a role requires approval |
| IAM-003 | Former employee accesses invoices through an existing session | Permission denied | Employment attribute is checked before role is checked |
| IAM-004 | Finance officer approves exactly $10,000 | Approval accepted | 10,000 is the threshhold, any more would ned approval|
| IAM-005 | Procurement officer modifies an approved purchase order | Permission denied | Clarity needed on what status can be edited |
| IAM-006 | Microsoft Graph fails during permission verification | Permission denied | Permissions could not be verified |
| IAM-007 | Procurement officer creates a purchase order | Permission granted | Proocurement offficers can create Purchase orders |
| IAM-008 | Finance Manager approves payment of $ 50,000 | Permission granted | Finance Managers can approve  high-value payments|

### Security challenge

Consider this employee

| Attribute | Value |
|---|---|
| Employee | Alice |
| Previous role | Procurement Officer |
| Current role | Finance Officer |
| Employment status | Active |
| Purchase order | PO-1001 |
| Purchase order creator | Alice |
| Associated invoice | INV-1001 |
| Invoice amount | $5,000 |
| MFA completed | Yes |

- If Alice was transfered to Finance department, she would still be able to approve the payment of the purchase order since it is not a high value purchase. 
- RBAC only will not prevent this transaction. We will need to implement Dynamic SoD to protect againsit this kind of potential abuse
- Static Sod should also be well implemented