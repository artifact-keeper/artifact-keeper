---
section: Security
issues: [#7524]
risk: low
migration: none
affects: [storage]
action_required: false
---
- **Promoting an artifact while its source repository is being deleted no longer records a copy without content** (#7524, GHSA-w55x-37gq-wm7f). On shared storage a promoted copy uses the source's object, which the delete could remove before the copy was recorded. A promotion or approval is now refused with 409 when its source is deleted during the copy, and with 503 and a request to retry when storage garbage collection is removing the content.
