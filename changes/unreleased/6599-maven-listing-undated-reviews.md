---
section: Fixed
issues: [#6599]
---
- **The Maven age gate no longer fills the review queue with versions it has not dated yet** (#6599). In `upstream_publish_time` mode, filtering a `maven-metadata.xml` whose `lastUpdated` is inside the window dates at most 64 POMs per request, and every version it had not dated yet was recorded as a pending review with no publish time. For a group with hundreds of versions (the AWS SDK) that produced thousands of reviews for versions that are months old, which never resolved by themselves. Such versions are still withheld from that listing, but no review is recorded for them; a download of the version dates it from its own POM as before, and is refused with a review when it is too young.
