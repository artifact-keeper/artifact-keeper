---
section: Added
issues: [#6730]
---
- **Every build can now verify PBKDF2 password hashes, so a later FIPS build can write them without locking anyone out on a rollback** (#6730). A stored `$pbkdf2-sha256$` or `$pbkdf2-sha512$` hash (PHC format, `i=N`, standard base64 without padding) is verified with PBKDF2 from aws-lc-rs, on the same blocking path and under the same auth-concurrency permit as bcrypt. It applies wherever a stored hash is checked: user passwords, API tokens, TOTP backup codes and the password-history check. Iteration counts outside 1,000 to 10,000,000 and any other `$pbkdf2-` string are rejected as malformed.

  Nothing writes PBKDF2 yet: new passwords, tokens and backup codes are still hashed with bcrypt, bcrypt verification is unchanged, and the unknown-user timing pad is still a bcrypt verify. This is step B of the FIPS/PQC rollout (#6728) and is backported to 1.12.5.
