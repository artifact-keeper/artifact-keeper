---
section: Fixed
issues: [#7631]
---
- **Repositories with the format `opentofu` work** (#7631). Every client request to such a repository was answered with `400 is not a Terraform repository`. They now behave like `terraform` repositories.
