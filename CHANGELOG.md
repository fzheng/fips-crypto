# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.2.2] - 2027-01-02

### Security

- Update the development lockfile to `minimatch` 11.0.31 and `@isaacs/nonrecursive-glob-match` 1.1.14 to address [excessive CPU use](https://github.com/advisories/GHSA-p9q2-3w37-w9wr) and [memory retention](https://github.com/advisories/GHSA-69rp-mmxg-f33g) during glob matching. Neither package ships in the library. The cryptographic implementations, public APIs and key formats are unchanged.

### Changed

- Build with TypeScript 7.1.2 while retaining TypeScript 5.9.3 for ESLint and editor compatibility. Update the paired ESLint tools, Vite, webpack, the Noble benchmark dependency and the pinned Codecov action.
- Give GitHub Actions runs descriptive titles. When `dev` catches up to `main`, CI and security checks can each reuse their successful `main` run for the same commit. New commits and pull requests keep all checks.

## [2.2.1] - 2026-12-21

### Added

- Try [PQC Messenger](https://fzheng.github.io/fips-crypto-demo/#messenger) and [Bitcoin Lab](https://fzheng.github.io/fips-crypto-demo/#bitcoin) from the README. The demos use sample data and run in your browser.
- The Publish workflow [verifies the public npm package and README](docs/SUPPLY-CHAIN.md#automatic-npm-verification) after each GitHub release. It retries while npm serves stale data and checks the downloaded archive, clean install, signatures and provenance against the tested release.
- Maintainers can [verify an existing npm release from GitHub Actions](docs/SUPPLY-CHAIN.md#manual-npm-verification) using its signed GitHub release archive, even after build artifacts expire.

### Changed

- Simplify the Quick Start, show the expected signature output and link to the [key exchange example](docs/API.md#establish-a-shared-secret-with-a-provider). The README now explains how to choose a distribution and find [security evidence](docs/SECURITY-ASSURANCE.md).
- Build with TypeScript 7 and check declarations with both the new compiler and the existing editor toolchain. Update fast-check for development tests. The cryptographic APIs and key formats are unchanged.

## [2.2.0] - 2026-12-20

### Added

- Reproduce ML-KEM fixtures with `encapsulateDeterministicForTests(algorithm, publicKey, seed)` from `fips-crypto/testing` in the full package. All three parameter sets require an explicit 32-byte test input. The [standards-only archive](docs/STANDARDS-BUILD.md) omits the helper.
- Measure [import and first-call latency](docs/PERFORMANCE.md#cold-start) in fresh Node.js processes and Chromium contexts with `npm run bench:cold`. Both distributions report raw samples and p50/p95. CI runs the benchmark without a timing threshold.

### Deprecated

- The raw and auto ML-KEM `encapsulate(publicKey, seed)` overload is scheduled for removal in 3.0.0. [Move deterministic trials to the test helper](docs/MIGRATION.md#upgrading-to-220) and use only `encapsulate(publicKey)` for live exchanges. Existing 2.x calls and `keygen(seed)` for standard key recovery remain compatible.

### Changed

- Start with an allowlisted [provider client](docs/PROVIDERS.md). The shorter README links to [byte formats and sizes](docs/API.md), [release evidence](docs/GOVERNMENT.md) and a dedicated [Bitcoin research](docs/BITCOIN.md) example. Standard algorithms and pinned drafts are unchanged.
- Check the installed README examples and versioned links, TypeScript deprecation hints and all 18 size rows. Test deterministic output against Noble and existing 2.x calls, including browser checks and standards-only exclusions.
- Update the RustCrypto crates, zeroize and wasm-bindgen together. Check SHAKE output against known answers and verify generated loader patches for both binding formats.
- Update Node.js declarations, Vitest, coverage and fast-check. Test both installed packages on Node.js 20 and run the full development suite on Node.js 22, 24 and 26.
- Refresh pinned GitHub Actions. Keep PR coverage reports in Actions and send authenticated Codecov uploads on pushes to `dev` and `main`.

## [2.1.0] - 2026-12-20

### Added

- Evaluate both distributions through the [Government Security Assurance Center](docs/GOVERNMENT.md). The release workflow generates [security evidence](docs/SECURITY-ASSURANCE.md) with software and cryptography inventories, test and scan reports, a PDF summary and archive digests.
- Install a separate [standards-only archive](docs/STANDARDS-BUILD.md) that omits Bitcoin and legacy recovery from the compiled WASM, JavaScript and declarations. The full npm package keeps both optional APIs.
- Select [WASM, native Node.js 26+ or a custom provider](docs/PROVIDERS.md) with per-client algorithm allowlists and private key handles.

- Compare nine operations across three representative parameter sets with `@noble/post-quantum` and native Node.js. [Measurements and methodology](docs/PERFORMANCE.md) include entry point sizes and reproducible commands.
- Run [Node.js](examples/node-worker.mjs) and [browser](examples/browser-worker.mjs) signing workers with disposable ML-DSA-65 keys. See the [browser build recipes](docs/BROWSERS.md).

### Changed

- Node.js and browsers share one WASM binary. The Node loader verifies it before use. The auto entry point reuses standard algorithm definitions and allows bundlers to drop unused wrappers.
- Browser builds now use a lazy ES module with top-level `await` and a relative WASM URL. Review the [asset migration steps](docs/MIGRATION.md#upgrading-a-browser-build), especially for esbuild and deployments that copy selected files.
- Existing 2.x public operations, key formats and Bitcoin draft revisions are unchanged. The new tools are development dependencies only.

### Security

- The [pre-release review](docs/SECURITY-REVIEW-210.md) tightened provider method selection, rejected inconsistent inputs and protected pending operations during key cleanup. Set timeouts for external providers because `destroy` waits for active operations.
- The verifier detects mixed full and standards-only targets. Release checks now cross-check individual inventory entries, installed package files and test results.

### Testing

- Test both packed distributions in browsers and against Node.js OpenSSL. Check the standards-only WASM export table and reject missing or inconsistent evidence.
- Require byte-identical rebuilds, npm, RustSec, OSV and ClamAV checks, and [GitHub attestations](docs/SUPPLY-CHAIN.md) before publishing. The GitHub release includes the archives, evidence ZIP and checksums.

- Run production webpack, Vite and esbuild bundles in Chromium, Firefox and WebKit. Tests cover lazy loading, worker replies, overlapping requests, failed WASM initialization and unavailable randomness.
- Check all three benchmark providers against one another before measurement. CI records raw timings and bundle sizes without imposing hardware-specific performance thresholds.

## [2.0.2] - 2026-12-20

### Added

- Run the [ML-DSA-65](examples/node-ml-dsa.mjs) and [ML-KEM-768](examples/node-ml-kem.mjs) examples on Node.js 26+ to exchange signatures and ciphertexts with OpenSSL in both directions.
- Check [raw byte formats and key containers](docs/INTEROPERABILITY.md) and [plan a hybrid migration](docs/MIGRATION.md#hybrid-migration) with your protocol provider.

### Documentation

- Clarified the standard API's initialization, error handling, seed recovery and 2.x compatibility policy. The [Bitcoin research guide](docs/BITCOIN.md) remains separate from the standard API.
- Existing 2.x imports, key formats and algorithms are unchanged. Hybrid key exchange and composite signatures require a separate protocol implementation.

### Testing

- Added regression tests for seeded keys across all 18 standard parameter sets and for promise results, validation failures and implicit rejection.
- Expanded CI to Node.js 22, 24 and 26 across three operating systems with a Linux compatibility check on 20. The Node.js 26 package check runs both new examples and the offline Bitcoin demo.

## [2.0.1] - 2026-12-20

### Documentation

- Try post-quantum migration with runnable examples for signing a release manifest, checking Base64 signature sizes and establishing a shared secret.
- Run the [offline Bitcoin demo](examples/bitcoin-proposals.mjs) to check SHRINCS signatures and P2MR proofs with disposable keys.
- Review parameter sizes, interoperability results and FIPS module validation requirements in the updated README.

### Release automation

- GitHub Actions now creates a GitHub release with changelog notes and the tested archive's SHA-256 digest after npm publication succeeds.

The cryptographic algorithms and API signatures are unchanged from 2.0.0.

## [2.0.0] - 2026-12-18

### Migration

**Breaking change for seed-only backups.** ML-KEM-512/768/1024 and ML-DSA-44/87 derive different keys from a given seed. Existing valid expanded keys remain usable. Read the [migration guide](docs/MIGRATION.md) before restoring from seeds.

### Added

- `fips-crypto/bitcoin` for offline testing of [draft BIP 363 v0.2.0 and draft BIP 360 v0.13.0](docs/BITCOIN.md). Generate SHRINCS keys, sign statelessly, verify both signature formats and check P2MR script commitments. No stateful signing or Bitcoin transaction support.
- `fips-crypto/legacy` provides `recoverV1KeyPair` for existing 1.0.0 seed backups.
- NIST ACVP key generation cases for all 18 parameter sets, libbitcoinpqc public keys and signatures, Python SHRINCS reference fixtures, P2MR vectors, an offline example and benchmarks.
- Real browser tests with Playwright and webpack, Node.js 26 interoperability tests against OpenSSL, and a [pre-release security review](docs/SECURITY-REVIEW.md).

### Fixed

- ML-KEM key generation includes the FIPS 203 dimension byte and canonicalizes encoded secret coefficients. ML-DSA-44/87 use FIPS 204 bounded sampling.
- ML-KEM rejects noncanonical encapsulation keys and decapsulation keys with mismatched embedded public-key hashes using `INVALID_KEY`. Invalid ciphertexts of the correct size still trigger implicit rejection.
- Binary inputs reject non-byte arrays before WASM conversion. Node Buffers and cross-realm Uint8Arrays remain supported.
- `npm run test:vectors` now runs the vector suites. Packed checks exercise the new subpaths in ESM, CommonJS and TypeScript. The Node build fails if the WASM integrity guard cannot be confirmed.

### Security

- Auto-initializing operations copy bytes before awaiting initialization and clear temporary copies on exit. See the [1.0.0 migration warning](docs/MIGRATION.md#mutable-inputs-in-100).
- ML-DSA returns `false` for malformed full-length hint encodings and stops before exhausting the signing mask nonce space. ML-KEM coefficient compression avoids division of sensitive inputs.
- Added drop guards for Rust-owned WASM secrets and selected SLH-DSA intermediates. SHRINCS checks the tag against the exact signature length before copying messages.
- Tightened integrity manifests and loader checks, updated development dependencies and isolated the release job so it can publish the tested archive by digest.

## [1.0.0] - 2026-03-25

### Added

- Runtime WASM integrity check: SHA-256 hash of the WASM binary is embedded in the Node.js loader at build time and verified before instantiation, blocking tampered binaries from executing
- Tests for the runtime integrity check (embedded hash correctness and tamper detection)
- `examples/quantum-safe-wallet.mjs`: end-to-end cryptocurrency wallet simulation demonstrating ML-DSA signature replacement with address-to-key binding validation

### Changed

- Version bumped to 1.0.0 — first stable release with a public API commitment
- Removed unused error codes (`DECAPSULATION_FAILED`, `VERIFICATION_FAILED`, `NOT_IMPLEMENTED`) from the public API to keep the 1.0.0 surface minimal
- Publish workflow migrated from long-lived `NPM_TOKEN` to OIDC trusted publishing for stronger supply chain security
- `picomatch` dev dependency updated to fix high-severity ReDoS vulnerability (CVE in transitive dep; not in published package)

### Fixed

- Socket.dev filesystem-access warning mitigated: the WASM binary is now verified against an embedded SHA-256 hash before `WebAssembly.Module` instantiation

## [0.7.0] - 2026-03-24

### Added

- Published benchmark results in README (ops/sec for ML-KEM, ML-DSA, SLH-DSA)
- `examples/` folder with 4 ready-to-run scripts: key encapsulation, digital signatures, hash-based signatures, CommonJS usage
- Node ESM distribution (`dist/node-esm/`) for correct WASM loading under Node.js without a bundler
- Packed-artifact smoke tests for Node ESM, CJS, and the integrity verifier CLI

### Changed

- README rewritten for developer onboarding: value proposition, "Try it now" code, benchmark tables, choosing parameter sets guide, and star CTA
- Browser runtime status narrowed from "Supported" to "Compatible" (not yet CI-validated)
- `fips-crypto/auto` documented as working with both ESM `import` and CommonJS `require()`
- Upgraded vitest from v1 to v4 and removed `vite-plugin-wasm` dependency
- Dropped Node.js 18 from CI matrix (EOL April 2025; vitest v4 requires Node 20+)
- `engines.node` bumped to `>=20.0.0`
- SLH-DSA internals refactored from per-variant arrow functions to string-based WASM binding lookup, eliminating 36 closure functions and improving coverage instrumentation
- `patch-wasm.cjs` now patches all JS files in both `pkg/` and `pkg-node/`, with detailed comments explaining the Socket.dev eval-risk mitigation

### Fixed

- Socket.dev eval-risk false positive in `pkg-node/fips_crypto_wasm.js` (previously only `pkg/fips_crypto_wasm_bg.js` was patched)
- ESM smoke test now uses `dist/node-esm/` instead of `dist/esm/` (bundler target), fixing WASM load failure on Node.js in CI
- Coverage thresholds now pass under vitest v4's stricter function instrumentation

## [0.6.0] - 2026-03-22

### Added

**SLH-DSA (FIPS 205) - full implementation**
- All 12 parameter sets: SHA2/SHAKE x 128/192/256 x fast/small
- Rust implementation (~6,000 lines): ADRS, tweakable hash (SHA-256/SHA-512/SHAKE-256), WOTS+, XMSS, FORS, hypertree, keygen/sign/verify
- 36 WASM bindings (12 parameter sets x 3 operations) via macro
- TypeScript wrappers with seed/key/signature/context validation
- Auto-init support (`fips-crypto/auto`)
- SLH-DSA compliance tests: 108 tests across all 6 fast variants, verified against an independent FIPS 205 implementation with 6 message scenarios each
- SLH-DSA benchmarks for fast variants

**Security hardening**
- ML-KEM encapsulation shared secret now uses `ZeroizeOnDrop`
- ML-DSA keygen intermediate buffers (`xi`, `rho'`, `K`) explicitly zeroized before return
- ML-DSA signing intermediate buffers (`k_bytes`, `rnd`, `rho''`) explicitly zeroized before return
- `docs/SECURITY-MODEL.md`: checksum-vs-provenance threat boundary documentation
- `SECURITY.md`: npm provenance verification instructions (`npm audit signatures`)

**Documentation and trust**
- FIPS 205 badge in README
- "Why fips-crypto?" comparison table updated with SLH-DSA coverage
- Runtime compatibility table (Node.js, browsers, Bun, Deno)
- Auto-init promoted as the default README quick start
- Package description updated to include FIPS 205
- Restored `slh-dsa`, `fips-205`, and `sphincs` keywords in `package.json`
- Publish workflow annotated for future OIDC trusted publishing migration

### Changed

- Package description now includes FIPS 205 (SLH-DSA)
- README quick start now leads with the auto-init entrypoint
- README, SECURITY, and contributor docs were updated to reflect the actual publish shape and verification flow
- README now documents SLH-DSA usage, validation scope, and the FIPS 140 disclaimer more clearly
- Package metadata now uses more precise security wording and broader npm discovery keywords
- SLH-DSA address structure fixed to match the NIST reference implementation byte layout
- SHA2 `T_l` uses SHA-256 for single-block `F`, SHA-512 for multi-block `H/T_l`, per FIPS 205 Section 10
- SHA2 `PRF` uses SHA-256 for all security levels, per FIPS 205 Section 10

### Fixed

- Repaired published CommonJS loading by routing CJS wrappers to the Node-oriented WASM package
- Rebuilt `dist/pkg` and `dist/pkg-node` from fresh inputs so stale WASM artifacts no longer leak into the packed package
- Published the integrity verifier with the npm artifact and exposed it as `fips-crypto-verify-integrity`
- Added packed-artifact smoke coverage for local validation, CI, and the publish workflow
- Made the packed-artifact smoke script work on Windows instead of assuming POSIX npm process lookup
- Explicitly zeroized additional ML-KEM seed, derivation, and rejection buffers in the Rust core
- SLH-DSA ADRS byte layout corrected to match NIST reference offsets
- SLH-DSA `set_type` no longer zeroes subsequent fields
- WOTS+ checksum decomposition digit extraction order corrected to MSB-first
- SHA2 `T_l` no longer uses MGF1 for multi-block inputs
- SHA2 `PRF` changed from HMAC to SHA-256 with padding
- Corrected `m` for `SLH-DSA-SHA2/SHAKE-128s`, `192s`, and `192f`

## [0.5.0] - 2026-03-20

### Added

**ML-DSA (FIPS 204) - full implementation**
- ML-DSA-44, ML-DSA-65, ML-DSA-87 key generation, signing, and verification
- Context parameter support (max 255 bytes per FIPS 204)
- Seed-based deterministic key generation (32-byte seeds)
- Rust implementation: NTT (q=8380417), polynomial arithmetic, ExpandA/ExpandS/ExpandMask/SampleInBall, FIPS 204 Algorithms 1-3
- 9 WASM bindings replacing ML-DSA stubs
- ML-DSA compliance tests using pre-generated vectors from an independent FIPS 204 implementation

**Supply chain integrity**
- SHA-256 checksums generated for built WASM and JS artifacts
- `npm run verify:integrity` for local artifact verification
- npm publish workflow with Sigstore provenance (`.github/workflows/publish.yml`)

**Performance benchmarks**
- ML-KEM benchmark suite: keygen, encapsulate, decapsulate for all 3 variants
- ML-DSA benchmark suite: keygen, sign, verify for all 3 variants
- Performance results published in README
- Benchmark step added to CI with artifact upload

**Auto-init entrypoint**
- `import from 'fips-crypto/auto'` with lazy initialization
- New `./auto` export in `package.json`

**Documentation**
- `SECURITY.md`: vulnerability reporting policy, response timelines, scope
- `CONTRIBUTING.md`: development setup, PR requirements, project structure
- `CHANGELOG.md`: backfilled history from 0.1.0 to present
- `docs/SECURITY-MODEL.md`: threat model, constant-time analysis, zeroization boundaries, RNG, and limitations
- FIPS 140 vs FIPS 203/204 compliance disclaimer in README
- "Why fips-crypto?" comparison table in README
- Framework integration patterns (Express, Next.js) for `init()`
- Subpackage import documentation for tree-shaking
- FIPS 204 badge

**Testing**
- Property-based tests with fast-check for ML-KEM
- Concurrent initialization safety for `init()` / `initMlKem()` / `initMlDsa()`
- Safeguard tests: cross-algorithm isolation, boundary values, API contract regression
- Script tests: checksum generation/verification, WASM patch, tamper detection
- Auto-init entrypoint tests
- 567 total tests (up from 324 in 0.4.0), 100% statement/function/line coverage

### Changed

- Package description updated to accurately reflect implemented algorithms (removed premature FIPS 205 claim)
- Coverage thresholds raised to 99/99/97/99 (statements/functions/branches/lines)
- Build scripts use `shx` for cross-platform compatibility
- README restructured for npm conversion
- JSDoc `@example` tags added to all 6 algorithm exports

### Fixed

- ML-DSA-65 signature size corrected from 3293 to 3309 bytes per FIPS 204
- Seed length validation added to ML-KEM key generation (64 bytes) and encapsulation (32 bytes)
- Post-build patch for Socket.dev false-positive eval detection in wasm-bindgen output

## [0.4.0] - 2026-03-15

### Added
- Cross-platform CI: Ubuntu, macOS, and Windows with Node.js 18, 20, 22
- Vitest setup file polyfilling `globalThis.crypto` for V8 coverage workers
- Codecov action upgraded to v5

### Changed
- License changed from GPL-3.0 to MIT
- Coverage thresholds updated

## [0.3.0] - 2026-03-01

### Added
- GitHub Actions CI with Rust and JS test jobs
- Codecov integration for coverage tracking
- 18 new validation tests, coverage from 96.1% to 99.61%

## [0.2.2] - 2026-02-20

### Fixed
- Missing `pkg/` directory in the published npm package

## [0.2.1] - 2026-02-19

### Fixed
- Missing WASM binaries in the published npm package
- Various bug fixes

## [0.2.0] - 2026-02-15

### Added
- FIPS 203 KAT vector compliance testing
- Comprehensive documentation and tests

### Fixed
- ML-KEM cryptographic implementation bugs

## [0.1.0] - 2026-02-01

### Added
- Initial release
- ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
- Key generation, encapsulation, and decapsulation
- Rust/WASM cryptographic core
- TypeScript/JavaScript wrappers with ESM and CJS support
- SLH-DSA parameter set definitions (stubs)

[Unreleased]: https://github.com/fzheng/fips-crypto/compare/v2.2.2...HEAD
[2.2.2]: https://github.com/fzheng/fips-crypto/compare/v2.2.1...v2.2.2
[2.2.1]: https://github.com/fzheng/fips-crypto/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/fzheng/fips-crypto/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/fzheng/fips-crypto/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/fzheng/fips-crypto/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/fzheng/fips-crypto/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/fzheng/fips-crypto/compare/1.0.0...v2.0.0
[1.0.0]: https://github.com/fzheng/fips-crypto/compare/0.7.0...1.0.0
[0.7.0]: https://github.com/fzheng/fips-crypto/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/fzheng/fips-crypto/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/fzheng/fips-crypto/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/fzheng/fips-crypto/compare/0.3.0...v0.4.0
[0.3.0]: https://github.com/fzheng/fips-crypto/compare/0.2.2...0.3.0
[0.2.2]: https://github.com/fzheng/fips-crypto/compare/v0.2.1...0.2.2
[0.2.1]: https://github.com/fzheng/fips-crypto/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/fzheng/fips-crypto/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/fzheng/fips-crypto/releases/tag/v0.1.0
