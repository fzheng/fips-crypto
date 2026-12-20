# Standards and validation status

| Published specification | Operation and parameter sets | Implementation boundary |
| --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-512, 768, 1024 | Key generation, encapsulation and decapsulation. The enclosing protocol authenticates peers and derives traffic keys. |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-44, 65, 87 | Key generation, pure message signing and verification with optional context. |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA with SHA2 or SHAKE, security parameters 128, 192 or 256 and small or fast variants | Twelve pure signature profiles with optional context. |

Use the [encoding guide](INTEROPERABILITY.md) and [cryptography inventory](DEPENDENCIES.md) to match the exact profiles. Neither signature API implements its prehash mode. The package provides no TLS stack, hybrid negotiation, independent entropy-source validation or key-management service. The [Bitcoin drafts](BITCOIN.md) and historical seed recovery mappings are outside this table and excluded from the [standards-only archive](STANDARDS-BUILD.md).

## What the evidence establishes

The [deterministic ML-KEM helper](MIGRATION.md#deterministic-test-vectors) exposes a test input for reproducible fixtures in the full package. It adds no algorithm or validation claim. For live exchanges, use fresh randomness from the selected provider and review its entropy source. Both distributions preserve the deprecated overload through 2.x.

- **Functional tests.** The project runs 162 key-generation cases derived from [NIST ACVP fixtures](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc) and [compares both directions with OpenSSL](INTEROPERABILITY.md#local-results-for-220). This covers selected inputs and operations. It is neither a complete conformance test nor an independent lab result.
- **Algorithm validation.** The [NIST CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) validates specific implementations. This project claims no algorithm certificate.
- **Module validation.** The [CMVP registry](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules) identifies validated modules and their security policies. This project has no FIPS 140-2 or 140-3 certificate. A separate provider's certificate does not extend to the wrapper or application.

When a validated module is mandatory, obtain the certificate number and status, confirm the exact version, operating environment, algorithm, approved service, mode and key boundary, and check your deployment against its security policy. Document the evidence with the system owner. The [provider API](PROVIDERS.md) enforces selection and an allowlist. It cannot validate a provider's claims.

[Return to the assurance center](GOVERNMENT.md)
