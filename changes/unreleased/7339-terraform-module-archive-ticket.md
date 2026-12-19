---
section: Fixed
issues: [#7339]
affects: [terraform]
---
- **`tofu init` / `terraform init` can install a module from a private Terraform repository with only a `credentials` block** (#7339). The client sends the registry credentials to the module `/download` but not to the `X-Terraform-Get` location it advertises, so the archive fetch got a `401` and `init` failed unless a `~/.netrc` entry supplied the token a second time. For an authenticated caller the location now carries a single-use download ticket bound to the exact `/archive` path, next to the `archive` hint (`…/archive?archive=tar.gz&ticket=<t>`), as the provider `download_url` and the network-mirror archives already do (#3588). Hosted, Remote and Virtual repositories are covered. An anonymous caller (public repository) keeps the plain location, and an upstream's own location (`git::`, `s3::`, an absolute URL) is handed through unchanged, without a ticket. A `HEAD` request on a ticketed URL (go-getter sends one before the `GET`) now checks the ticket without using it, so the `GET` that follows still succeeds and the ticket still gives exactly one download.
