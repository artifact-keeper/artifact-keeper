---
section: Fixed
issues: [#6402]
---
- **The root simple index of a Remote PyPI repository no longer lists the proxy cache in object storage on every request** (#6402). Each `GET /pypi/{repo}/simple/` listed the whole `simple/` cache prefix to find the projects the proxy had served, a paginated LIST per 1000 keys on S3, GCS and Azure, paid on every request and per Remote member of a virtual. The names now come from the proxy cache catalog in one query. Storage is listed only when the catalog holds no project at all for the repository: a project whose catalog row is missing (cached before migration 159, or a best-effort catalog write that failed) drops out of the root index as soon as any other project is cataloged, and comes back the next time its project index is fetched through the proxy. Its own `/simple/<project>/` page keeps working
