---
section: Security
issues: [#7366]
---
- **Deleting a repository no longer removes stored content another repository has just uploaded** (#7366, GHSA-w55x-37gq-wm7f). The background cleanup after a repository delete removed objects it had judged unshared when the delete started, so identical content uploaded into another repository on the same storage in the meantime could lose its stored bytes; the cleanup now re-checks each object's references immediately before deleting it, serialized with upload commits, and an upload whose content was removed before it committed is refused with a retryable 503 instead of being recorded without its bytes.
