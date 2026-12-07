---
section: Fixed
issues: [#6652]
---
- **A Hugging Face Remote now sees a file added upstream to an existing revision, after the cache TTL** (#6652). The Remote cached model info and tree listings at a 40-character commit `sha` as immutable (#5283). An Artifact Keeper hosted repository derives its `sha` from the model and revision only, so a file added to a revision is listed under the same `sha`, and a Remote over it kept the old listing forever: `snapshot_download` through it returned the old files with no error. Model info and listings at a `sha` are now revalidated after the TTL like those at a branch; files at a `sha` (`<model>/resolve/<sha>/...`) stay immutable. A Remote that must keep serving these listings after its upstream goes away needs a raised cache TTL or `cache_only` mode, as model info at a branch already did.
