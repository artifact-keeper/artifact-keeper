---
section: Fixed
issues: [#7177]
risk: behavior-change
migration: none
affects: [pypi, remote, virtual, quarantine]
action_required: false
---
- **A PyPI simple page leaves out the files the Package Age Policy holds** (#7177, a follow-up to #5933). On a Remote with the policy on, and in a Virtual over one, the simple index (HTML and PEP 691 JSON) listed a version uploaded inside the window, so `pip install` and Poetry picked it and stopped at its file's 409 "Artifact is quarantined and pending security review". A file whose upload time is inside the window now drops out, dated by its own PEP 700 `upload-time` or `data-upload-time`, else by its version's time from the upstream JSON API, and a version left without files leaves the PEP 691 `versions` list and the legacy `releases`. The file comes back when its window ends. The legacy JSON API (`/pypi/<project>/json` and `/pypi/<project>/<version>/json`) leaves the same files out, and the document itself is no longer held: it took its hold from the upstream response like a package file, so under the policy it answered 409 for the whole window, as simple pages did before #5933. A Virtual now filters a member's page by what it is, so a JSON page served to an HTML client or a mislabeled one no longer skips the Age Gate and the hold. A file with no known upload time stays listed and keeps its own hold, as does an undated file when the upstream JSON API can't be read. The npm packument got the same in 1.12.2 (#6108). Contributed by @nicola-preda.
  Trade-off: a file an admin releases before its window ends stays out of the listing until the window passes, as on npm.
