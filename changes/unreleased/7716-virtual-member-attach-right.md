---
section: Fixed
issues: [#7716]
risk: behavior-change
migration: none
affects: [virtual, api]
action_required: false
---
- **An admin of a virtual repository can remove and reorder its members without a grant on them** (#7716). `DELETE /api/v1/repositories/{key}/members/{member_key}` and `PUT .../members` answered 403 "Attaching internal repository" for an internal member the caller had no read grant on, although nothing was attached. Both now need only `admin` on the virtual repository for a member that the caller sees in the member list. Attaching a member, or attaching it again after it was removed, still needs the read grant. A private member that is hidden from the caller answers with the same 404 as a repository that does not exist. If a member that the caller may not attach is removed by someone else during a `PUT`, the request answers 409 and changes nothing.
