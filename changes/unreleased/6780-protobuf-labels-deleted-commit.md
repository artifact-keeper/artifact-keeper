---
section: Fixed
issues: [#6780, #6606]
---
- **Protobuf/BSR labels no longer name a commit that was deleted** (#6780, #6606). The module's `_labels` document maps each label to a commit, and no delete or lifecycle sweep removed a label when its commit was deleted. So GetLabels and label resolution kept advertising the commit, and `buf` then got a 404 when it fetched it. Labels whose commit is no longer live are now dropped whenever the label index is read. That covers every way a commit can be deleted. The stored document is left as it is, so restoring or re-pushing the commit brings its labels back.
