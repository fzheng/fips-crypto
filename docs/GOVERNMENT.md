# Government Security Assurance Center

Use this guide to decide whether to pilot **fips-crypto 2.2.0** in a JavaScript or TypeScript system. Start with test data. Identify the system owner, its cryptographic requirements, where private keys may reside and who can approve residual risks.

**Approval boundary.** This project has no CAVP algorithm validation, FIPS 140 module validation, independent security audit or government endorsement. Where a validated module is required, limit this library to evaluation until your authorizing official has reviewed a deployment that meets the requirement. Neither an algorithm name nor a provider selection establishes that status.

## Choose the evaluation

| Your question | Evidence to collect | When to pause |
| --- | --- | --- |
| Can we exchange keys and signatures with another implementation? | [Standards mapping](STANDARDS-COMPLIANCE.md), [OpenSSL results](INTEROPERABILITY.md) and a test with your actual peer | The encoding, signing context or protocol differs |
| Can we exclude Bitcoin, v1 recovery and the test helper? | Install the [standards-only archive](STANDARDS-BUILD.md) and check its exports and cryptography inventory | The lockfile resolves the full registry package |
| Can we keep test inputs out of live exchanges? | Use the [provider client](PROVIDERS.md) and review [seed handling](MIGRATION.md#upgrading-to-220) in every wrapper | A live path supplies ML-KEM randomness. Both 2.x archives still support the deprecated overload. |
| Can keys stay in our existing service? | Test a [provider adapter](PROVIDERS.md) with a disposable key reference and an explicit algorithm allowlist | Any operation exports a restricted key, loses context or silently changes backend |
| Can we trace what we installed? | [Authenticate the artifacts](SUPPLY-CHAIN.md), compare [component inventories](DEPENDENCIES.md) and [repeat the build](REPRODUCIBLE-BUILDS.md) | A signature, checksum, source identity or required test is missing or differs |
| What remains our responsibility? | [Threat model](THREAT-MODEL.md), [audit record](SECURITY-AUDITS.md) and [vulnerability process](VULNERABILITY-MANAGEMENT.md) | There is no owner for key custody, updates, monitoring or rollback |

## Review one version

From [GitHub Releases](https://github.com/fzheng/fips-crypto/releases), select the exact version under review. For releases built with the 2.2.0 workflow, collect both tarballs, `SHA256SUMS` and `fips-crypto-2.2.0-security-evidence.zip`. [Verify them before installation](SUPPLY-CHAIN.md#verify-a-release). Start with the PDF summary, then check the [evidence index](SECURITY-ASSURANCE.md). A local build without release attestations is suitable for rehearsing these steps.

1. Inventory the existing algorithm, protocol, stored keys, confidentiality lifetime, message limits, peer versions and fallback paths. Record the applicable agency requirements.
2. Pilot one flow, such as ML-DSA-65 verification of a signed manifest. Test an altered message, wrong context, disabled provider and oversized input. Confirm that failures stop processing. [Measure first use, warmed latency and payload size](PERFORMANCE.md) in your environment.
3. Record the package and WASM digests, source commit, provider and configuration, tests, findings, approval owner and next review date. Rehearse rotation and rollback without disabling verification. Repeat the review when the version, provider or environment changes.

## Policy context

[OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf) addresses U.S. federal migration to post-quantum cryptography and excludes national security systems. [OMB M-26-05](https://www.whitehouse.gov/wp-content/uploads/2026/01/M-26-05-Adopting-a-Risk-Based-Approach-to-Software-and-Hardware-Security.pdf) describes a risk-based approach to software assurance. Confirm applicable acquisition terms with your agency. These reports can inform a review under [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final). They do not certify conformance or authorize deployment.

For offline research, the full package retains the [experimental Bitcoin APIs](BITCOIN.md). Keep test keys and environments separate from the pilot.
