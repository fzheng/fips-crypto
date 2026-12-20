# Security Policy

For acquisition or deployment review, use the [Government Security Assurance Center](docs/GOVERNMENT.md), [standards mapping](docs/STANDARDS-COMPLIANCE.md) and [audit record](docs/SECURITY-AUDITS.md). Neither build has FIPS 140 validation. An adapter for a validated device does not extend the device's validation to this package.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.2.x   | In development |
| 2.1.x   | Yes       |
| 2.0.x   | Yes       |
| 1.0.x   | Yes       |
| 0.7.x   | Yes       |
| < 0.7   | No        |

Before upgrading, review [seed backup compatibility](docs/MIGRATION.md). Version 1.0.0 uses different seed derivations for ML-KEM and ML-DSA-44/87. Version 2 also rejects malformed ML-KEM keys.

The [Bitcoin APIs](docs/BITCOIN.md) target specific draft revisions for offline testing. Never use them to secure real funds. Treat a signature or proof accepted contrary to the pinned specification as a security issue. Please include the draft revision and a minimal reproduction using disposable test data. Never submit live keys, wallet seeds or production secrets.

Read the [2.1.0 internal review](docs/SECURITY-REVIEW-210.md) for provider, worker and distribution checks. The [2.0.0 review](docs/SECURITY-REVIEW.md) covers changes before publication. **1.0.0 users of the auto entry point** should keep byte arrays unchanged until the promise settles and read the [buffer reuse guidance](docs/MIGRATION.md#mutable-inputs-in-100).

## Maintenance and compatibility

Security and correctness of the standard ML-KEM, ML-DSA and SLH-DSA APIs take priority. The [supported versions](#supported-versions) table covers security fixes. Check the [release notes](https://github.com/fzheng/fips-crypto/releases) for changes affecting your deployment.

We aim to review maintenance work quarterly and release security fixes as needed. The next maintenance cycle focuses on interoperability, safe defaults and regressions in the existing APIs. We plan no new algorithm families, protocol implementations or bundled providers during that cycle. This is a planning target, with no fixed release dates.

**ML-KEM in 2.2.0.** The second argument to the byte API's `encapsulate` is deprecated and scheduled for removal in 3.0.0. [Migrate test fixtures](docs/MIGRATION.md#deterministic-test-vectors) to the full package's `/testing` entry point. Keep it out of production. Standard key recovery via `keygen(seed)` remains supported. Use the [provider client](docs/PROVIDERS.md) to keep caller seeds out of the application interface.

- **Standard API in 2.x.** Minor and patch releases preserve existing export names, parameter-set identifiers, [raw key, signature and ciphertext formats](docs/INTEROPERABILITY.md#standard-api-encodings) and key derivation for valid standard seeds. The same seed and parameter set must restore the same key pair. Randomized operations can produce different bytes on every call.
- **Corrections.** Validation may tighten for invalid inputs. We document affected inputs, security implications and migration steps. A correction that would change a valid key identity requires a versioned migration path.
- **Deprecations.** We announce deprecations in the changelog and [migration guide](docs/MIGRATION.md) before removing a standard API in a major release. The legacy entry point remains dedicated to the five affected 1.0.0 derivations.
- **Bitcoin experiments.** Compatibility is specific to the [documented draft revisions](docs/BITCOIN.md). Review revision and fixture changes before updating a prototype. Future draft formats can differ.

## Reporting a Vulnerability

If you discover a security vulnerability in fips-crypto, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

### How to Report

1. **GitHub Security Advisory** (preferred): Use [GitHub's private security advisory feature](https://github.com/fzheng/fips-crypto/security/advisories/new) to report the issue confidentially.

2. **Email**: Contact the maintainer directly via the email associated with the [GitHub profile](https://github.com/fzheng).

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Affected versions
- Potential impact assessment

### Response Timeline

- **Acknowledgment**: Within 48 hours
- **Initial assessment**: Within 7 days
- **Fix or mitigation**: Depends on severity, targeting:
  - Critical: 48 hours
  - High: 7 days
  - Medium/Low: Next release cycle

See [vulnerability management](docs/VULNERABILITY-MANAGEMENT.md) for containment, artifact comparison and follow-up.

### Scope

- Provider allowlist violations, private-handle lifetime errors or unintended backend changes
- Inclusion of excluded code in a standards-only build, incomplete evidence or mismatched release assets

The following are considered in-scope for security reports:

- **Cryptographic correctness** — Incorrect output or validation against FIPS 203/204/205, the pinned Bitcoin drafts or the v1 recovery mappings
- **Side-channel leaks**: Timing or other observable differences that leak secret key material
- **Supply chain tampering**: Modifications to published WASM binaries or JS bindings not matching source
- **Memory safety**: Issues in the Rust/WASM boundary that could leak or corrupt secret data

### Out of Scope

- Denial of service via large inputs (expected behavior for cryptographic operations)
- Issues in development dependencies not affecting the published package
- Theoretical quantum attacks (these algorithms are designed to resist them)

## Supply Chain Verification

[Authenticate release assets](docs/SUPPLY-CHAIN.md) before installation. Starting with the 2.1.0 workflow, the full npm package and the [standards-only archive](docs/STANDARDS-BUILD.md) have separate digests and [inventories](docs/DEPENDENCIES.md). The following check covers only the WASM and JS bindings after installation.

```bash
node ./node_modules/fips-crypto/dist/verify-integrity.cjs

# Or from the package directory itself
npm run verify:integrity
```

Since 2.1.0 the verifier checks the shared WASM binary and both sets of JavaScript bindings. See [browser deployment and worker boundaries](docs/BROWSERS.md) for asset and key handling. It requires trusted manifests and verifier code. The built-in runtime check applies only to Node and trusts the loader. Review the origin of the entire package before running its code.

## Verifying Package Provenance

The release workflow requests [npm provenance](https://docs.npmjs.com/generating-provenance-statements), linking each release to a specific GitHub Actions workflow run via Sigstore attestation.

### Verify with the npm CLI

```bash
npm audit signatures
```

Check the attestation for the expected repository, workflow and commit. A valid signature on a package alone does not establish its source or the security of its code.

A package signed by an unexpected workflow or without the expected provenance should be investigated. A compromised build environment or malicious source commit can produce both matching checksums and a valid attestation. See the [security model](docs/SECURITY-MODEL.md#checksums-vs-provenance-threat-boundaries).
