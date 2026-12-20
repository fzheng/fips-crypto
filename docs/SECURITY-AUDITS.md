# Security reviews and audit status

| Evidence | Scope | Limits |
| --- | --- | --- |
| [Internal review for 2.0.0](SECURITY-REVIEW.md) | Earlier Rust, JS and packaging work, checked fixes and open issues | Historical scope. It predates the 2.1.0 provider interface, standards build and evidence workflow. |
| [2.1.0 pre-release review](SECURITY-REVIEW-210.md) | Provider lifecycle, worker input handling, mixed installations, evidence and release controls | Internal engineering review with automated regression tests. External adapters used test doubles. |
| [2.1.0 test record](INTEROPERABILITY.md#local-results-for-210) | Functional checks with test vectors, OpenSSL, browser engines and installed packages | Local testing cannot establish resistance to side channels or correct use in a specific deployment. |
| [2.2.0 test record](INTEROPERABILITY.md#local-results-for-220) | ML-KEM test inputs, key recovery compatibility, installed package boundaries and first use | Deprecation helps callers migrate. The old two-argument call remains usable through 2.x. |
| [Automated evidence](SECURITY-ASSURANCE.md) | Per-archive inventories, checksums, tests, rebuild comparisons and recorded scans | Project-generated reports depend on the builder and available advisory and malware databases. |
| Independent audit or certification | None claimed | There is no independent audit report, CAVP certificate or FIPS 140 validation for this library. |

For an external review, scope the exact commit, Rust features, WASM bindings, provider policy and adapter, deployment configuration, CI permissions and delivered artifacts. Ask for methodology, exclusions, findings and retest evidence. Maintain a separate record for every HSM or KMS that holds application keys.

[Standards and validation](STANDARDS-COMPLIANCE.md) · [Threat model](THREAT-MODEL.md) · [Private reporting](VULNERABILITY-MANAGEMENT.md)
