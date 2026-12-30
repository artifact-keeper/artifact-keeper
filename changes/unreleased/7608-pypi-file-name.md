---
section: Security
issues: [#7608]
risk: behavior-change
migration: none
affects: [pypi, helm, hex, rpm, rubygems, cran, ansible, puppet]
action_required: true
---
- **A hosted PyPI repository could serve other bytes, uploaded later, for a released file** (#7608, GHSA-wprr-wrrq-4m66). An upload did not have to be named after its project and version, and a download looked the file up by its name alone. A user with write access could store other bytes for `proj-6.0.tar.gz` as version `6.0.0` or under another project, and pip could then install them.

  A twine upload of a wheel, `.tar.gz` or `.zip` is now refused with 400 when its file name does not spell the project and version it is uploaded as. This includes the platform archives of `bdist_dumb`, such as `proj-1.0.linux-x86_64.tar.gz`. A release file that a PyPI, Poetry or Jupyter repository already holds with other bytes is refused with 409 on every route: twine, a plain PUT, chunked upload, replication, promotion and approved promotion. Another spelling of the same file counts as that file, for example `Proj-6.0.tar.gz` or `proj-6.0.0.tar.gz`. So does a file that was deleted earlier. Other uploads work as before.

  Downloads and `.metadata` answer with the requested project's file, and with the first one stored if there are several. The index lists that one only. Helm, Hex, RPM, RubyGems, CRAN, Ansible and Puppet downloads also answer with the first stored file of a name now. Contributed by @nicola-preda.

  **Action required:** files stored before this release are not changed. To find file names that a repository holds with different bytes, run `SELECT r.key, regexp_replace(a.path, '^.*/', '') AS filename, array_agg(a.path ORDER BY a.created_at) AS paths FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.format IN ('pypi', 'poetry', 'jupyter') AND a.is_deleted = false GROUP BY 1, 2 HAVING count(DISTINCT a.checksum_sha256) > 1;`. A download prefers the file of the requested project, and the first stored one within it. Check that this is the release you published. Other spellings of a file name are not found by this query.
