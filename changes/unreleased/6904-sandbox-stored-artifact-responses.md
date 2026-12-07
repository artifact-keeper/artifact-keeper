---
section: Security
issues: [#6904]
---
- **Stored and proxied artifact bytes are never served as active content in the instance origin** (#6904, GHSA-r9h6-3vp3-mpx9). The backend answers on the same origin as the web UI, and routes that return artifact bytes sent them with the uploader's or upstream's type, often inline, so a browser could render an artifact as a page of the instance. Every response except the pages the backend renders for browsers (the device approval page and Swagger UI) now carries a `sandbox` Content-Security-Policy (`sandbox; default-src 'none'; frame-ancestors 'none'` by default, or a strict `sandbox` policy added beside a route's own), is sent as an attachment when its type can carry script (HTML, XHTML, SVG and XML, including any `+xml` type), and has a JavaScript type replaced by `text/plain`. The bytes themselves are unchanged, and the web UI preview is unaffected. The PyPI simple index still renders inline in a browser, sandboxed.

  Behaviour changes for operators:

  - **HTML, SVG and XML files in Generic repositories (hosted documentation, coverage reports) now download instead of rendering in the browser.** Serve such sites from a separate origin if they must render.
  - **Every response outside the device page and Swagger UI carries a `sandbox` CSP,** so some browsers (Chrome among them) may refuse to show a PDF inline; download it instead.
  - **JavaScript files are served as `text/plain`, without a `charset` parameter.** Package managers read the bytes and are unaffected; a page that loads a script from the instance with `<script src>` no longer runs it.
