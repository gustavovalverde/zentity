---
"@zentity/sdk": patch
---

The JWKS and OpenID token verifiers expose the signature verification key in the typed result. Relying parties can use its curve when validating an ID token's `at_hash`.
