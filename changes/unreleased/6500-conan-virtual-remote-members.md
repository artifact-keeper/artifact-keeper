---
section: Added
issues: [#6500]
---
- **A Conan virtual repository now resolves recipes through its Remote members** (#6500). `conan install -r <virtual>` failed for any recipe that only a Remote member could supply: the `/latest`, `/revisions` and files-list endpoints, for recipes and packages, consulted hosted members only, so the virtual answered 404 although `/search` and file downloads through it already reached the remote. These six endpoints now ask the Remote members in priority order when no hosted member holds the reference, each from its local cache first and then its upstream. A hosted member that holds the reference always answers, whatever the member priorities, so an internal recipe is never shadowed by a public recipe of the same name. Only members the caller may read take part (#3323), and an upstream outage with no other answer is surfaced as a 5xx, not a 404 (#3887).
