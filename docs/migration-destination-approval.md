# Approving migration destinations

Run an assessment with the same source, filters and repository mappings as the transfer. Read the assessment as an unrestricted administrator. Each source repository has a destination key, a decision, and the target visibility. The server cannot prove that source and target permissions give the same people access. It returns permissions_verified as false even when the keys match.

Review the destination grants, group membership, project rules and global roles. If the audience is appropriate, copy each reuse_fingerprint into approved_destinations under the **source** key in the new transfer job configuration. For example, a mapping from libraries to imported-libraries would use this configuration after substituting the returned fingerprint.

    {
      "repo_mappings": {"libraries": "imported-libraries"},
      "approved_destinations": {"libraries": "<reviewed fingerprint>"}
    }

Only an unrestricted administrator can submit reuse approvals. Omit the entry for a new private destination. The worker records its initial fingerprint in the same transaction that creates the repository. This lets a resumed job distinguish its own repository from an unrelated one.

The worker checks the whole plan before provisioning and rechecks the destination before each repository transfer, including on resume. A missing or stale approval stops the job. Reassess and create a new job after reviewing the changes. Existing jobs that rely on implicit reuse also require this step.

The fingerprint detects changes to repository identity, key, format, type, visibility, project, repository and project grants, associated group memberships, and assigned roles. It cannot verify external identity provider behavior or freeze permissions for the duration of a transfer. Avoid changing grants during a migration.

## Upgrading an installation

Finish or pause active transfers before upgrading and drain old workers. Upgrade all API and worker replicas before accepting new approvals. An older worker ignores the new field and can still reuse a destination implicitly. The same restriction applies to rollback.

Jobs with no approval map still deserialize. Assessments and dry runs need no approval. A live job with only new destinations can proceed unchanged. For a queued or paused job with an existing destination, including one created by a previous worker that saved no fingerprint, run a new assessment and create a replacement transfer with the reviewed approvals. Check the duplicate handling setting before replaying a partially completed job. The replacement job has its own progress counters.

A repository-scoped token cannot preview destination details or approve reuse. Existing clients can omit the new field when creating fresh destinations. Clients migrating into existing repositories must submit the approval map before a live transfer.
