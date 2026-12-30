---
section: Fixed
issues: [#7212]
risk: low
migration: none
affects: [remote, pypi]
action_required: false
---
- **A Remote no longer caches part of a chunked upstream body when its fill is cancelled** (#7212). A streamed fill checked what it wrote only against the upstream `Content-Length`, and the tee closed its channel the same way at upstream EOF and when the fill was dropped. So with an upstream that sends no length (chunked), a fill cancelled with its client (`PROXY_UPSTREAM_FINISH_FILL_ON_DISCONNECT=false`, no detached-fill permit free, or the drain deadline) committed the bytes it had as the whole object, with a sidecar and a catalog row, and later requests were served that prefix from the cache. The tee now tells the writer when it saw the end of the upstream body (its EOF, or its last advertised byte), and a write that ended before that is discarded, so the next request fetches from the upstream again. The PyPI write-back of a refetched local file had the same gap and now deletes a prefix written for a body that never ended. So the caches can see the upstream end, a file the PyPI file route refetches from an upstream that sends no length is now answered chunked instead of with the stored row's `Content-Length`, and a refetch with a length advertises that length. Entries already cached short stay until they expire or are evicted. Contributed by @nicola-preda.
