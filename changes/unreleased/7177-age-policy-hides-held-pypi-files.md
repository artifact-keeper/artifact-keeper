---
section: Fixed
issues: [#7177]
risk: behavior-change
migration: none
affects: [pypi, remote, virtual, quarantine]
action_required: false
---
- **A PyPI simple page leaves out the files the Package Age Policy holds** (#7177, a follow-up to #5933). On a Remote with the policy on, and in a Virtual over one, the simple index (HTML and PEP 691 JSON) listed a file uploaded inside the window, so `pip install` and Poetry picked it and stopped at its 409 "Artifact is quarantined and pending security review". Such a file now drops out, dated by its own PEP 700 `upload-time` or `data-upload-time`, else by its upload time in the upstream JSON API, so a wheel uploaded yesterday for an old release drops out while the release's older files stay. A version left without files leaves the PEP 691 `versions` list. The file comes back when its window ends. The legacy JSON API (`/pypi/<project>/json` and `/pypi/<project>/<version>/json`) leaves the same files out, and the document itself is no longer held: it took its hold from the upstream response like a package file, so under the policy it answered 409 for the whole window, as simple pages did before #5933. A release whose every file is held now answers 404 there instead of 409, as under the Age Gate. A Virtual now filters a member's page by what the body is, so a JSON page served to an HTML client or a mislabeled one no longer skips the Age Gate and the hold. A file with no known upload time stays listed and keeps its own hold, as does an undated file when the upstream JSON API can't be read (a failed read is retried after 15 s, and its body is capped at 128 MiB). The npm packument got the same in 1.12.2 (#6108). Contributed by @nicola-preda.
  Trade-off: a file an admin releases before its window ends stays out of the listing until the window passes, as on npm.
