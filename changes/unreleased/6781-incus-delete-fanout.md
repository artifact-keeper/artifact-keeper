---
section: Fixed
issues: [#6781, #6606]
---
- **Deleting an Incus image now runs the same follow-up steps as any other delete** (#6781, #6606). The native `DELETE /incus/<repo>/images/...` endpoint flipped `is_deleted` with a raw UPDATE and stopped there. Peers were not sent a delete, no `ARTIFACT_DELETED` audit row was written, webhooks and email subscriptions saw no `artifact.deleted` event, and the image stayed in search results. The delete now records the follow-up steps in its own transaction and runs them after it commits, as the Helm and Conan deletes do (#6489). If the backend restarts in between, the next lifecycle tick finishes them.
