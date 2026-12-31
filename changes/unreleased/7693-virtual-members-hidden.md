---
section: Fixed
issues: [#7693]
risk: behavior-change
migration: none
affects: [virtual, api]
action_required: false
---
- **Editing the members of a virtual repository no longer removes members the caller cannot see** (#7693). `PUT /api/v1/repositories/{key}/members` replaces the full member list, but the list a caller gets leaves out the private members they have no access to. Changing the order in the web UI and saving therefore removed those members without a word. They now stay, in their place among the others, and the response still does not list them. Where the supplied priorities leave no room for such a member, the priorities after it move up, so a priority can come back higher than it was sent. An empty list removes only the members the caller can see. For a caller who can see every member, such as an administrator, nothing changes: members left out of the list are removed.
