---
section: Security
issues: [#6901]
---
- **A state-changing request authenticated with HTTP `Basic` is refused when the browser marks it as sent from another origin** (#6901, GHSA-755g-4f83-vxj7). The format routes answer an unauthenticated request with a `Basic` challenge, so a browser keeps credentials typed into its login prompt and re-sends them on later requests to the instance, including ones another site starts. The CSRF check exempted every `Authorization` header, so such a request was accepted. A `POST`, `PUT`, `PATCH` or `DELETE` authenticated with `Basic` now answers `403` when `Sec-Fetch-Site` is present and is neither `same-origin` nor `none`, or when `Sec-Fetch-Site` is absent or `none` and `Origin` is not the request's own origin (`Origin: null` counts as another origin). The check runs on the format routes, `/api/v1` and `/v2`. Native clients (pip, twine, npm, Maven, Gradle, Helm, Docker, Cargo, Go, NuGet, conda, curl) send neither header and are unaffected, and so is the web UI, which uses the session cookie.

  Behaviour changes for operators:

  - **A cross-origin web application that sets `Authorization: Basic` from JavaScript on mutations now gets `403`.** Use an API token (`Bearer`), which this check never refuses.
  - **Behind a reverse proxy that rewrites `Host` without preserving it, on a plain-HTTP deployment**, a browser's same-origin `Basic`-authenticated mutation no longer matches its `Origin` and is refused. `X-Forwarded-Host` is not read. Configure the proxy to preserve `Host`, or use an API token.
