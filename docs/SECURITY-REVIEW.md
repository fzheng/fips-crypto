# 2.0.0 pre-release security review

**17 December 2026 · Local source and package review**

> This record covers 2.0.0 only. See the [2.1.0 test results](INTEROPERABILITY.md#local-results-for-210), [worker boundaries](SECURITY-MODEL.md#worker-boundaries) and [instructions for repeating the checks](../CONTRIBUTING.md#browser-and-release-checks).

The review covered the TypeScript entry points, Rust algorithms and WASM bindings, deterministic recovery, draft Bitcoin formats, integrity tooling and npm release workflow. It included source inspection, negative tests, independent implementations and installation of the built package. It provides no independent audit, FIPS 140 validation, constant-time guarantee or Bitcoin consensus approval.

**Upgrading from 1.0.0.** The 1.0.0 auto wrappers can operate on changed inputs when an application reuses a buffer before the promise settles. Check the [migration guidance](MIGRATION.md#mutable-inputs-in-100).

## Findings and changes

Priorities reflect impact and preconditions in this library. They are qualitative assessments.

| Priority | Finding | Resolution and evidence |
| --- | --- | --- |
| High when buffers are reused | The auto API awaited initialization before reading arguments. Immediately clearing the seed could generate the all-zero-seed key. Overwriting a message could change what was signed. The issue reproduced with a warm module and in Chromium. | Snapshot validated byte arrays before yielding. Wipe those copies on success or failure. Regression tests mutate Buffers and views during key generation, KEM, signing and verification. A failed initialization can be retried. |
| Medium | Noncanonical ML-DSA hints of the correct length could throw during verification, disrupting callers that expect a boolean. | Follow [FIPS 204 Algorithm 8](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf#page=37). All three sets reject duplicate or unordered indices, invalid counts and nonzero padding with `false`. Size errors remain distinct. The signer also checks that an entire mask nonce range fits before each attempt. |
| Medium | The integrity CLI could report success for missing or incomplete checksums. Loader changes could make a stale guard appear sufficient. | Check the exact files for both targets, reject invalid digests, unexpected executable files and symlinks, and verify the actual Node loader guard. Mutation tests run in isolated copies. The Node loader rejected a changed binary. |
| Medium | The tag workflow could build with publishing privileges and repack after testing. | Require an exact package version tag, pin actions, use locked installs, exercise the archive, and verify its digest in a separate OIDC publishing job. Local actionlint passed. No live publication or registry configuration test was performed. |
| Defense in depth | ML-KEM compression used division and remainder on sensitive inputs. Timing depends on the generated machine code. | Use fixed arithmetic for normalization and compression. Exhaustive comparison with [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) rounding passed for 65,536 signed inputs at each of five widths. This does not establish constant-time execution. |
| Defense in depth | Some temporary key, mask and hash-chain buffers could survive normal deallocation. | Added Rust drop guards and explicit overwrites for selected Rust, WASM and JS copies, including error paths. Compiler temporaries, hash internals, runtime copies and memory after a trap remain outside this guarantee. |
| Development dependencies | The lint dependency tree included an npm advisory. Cargo audit reported three advisories on test-only `serde_json` and a yanked `pin-project-lite`. | Updated ESLint and the lockfiles. Rechecks found no reported advisories. The package declares no runtime npm dependencies. |

## Verification record

Local host used macOS 27.2.1 on Apple Silicon, Rust 1.97.1, wasm-pack 0.14.0, Node.js 26.15.1, OpenSSL 4.1.1 and npm 12.2.3.

| Check | Result |
| --- | --- |
| Rust debug and optimized tests | 236 passed in each mode |
| Vitest | 998 passed, including 368 in the vector subset. TypeScript source coverage reached 100% lines and 99.39% branches. The untested branch encodes a script larger than 4 GiB. |
| Native OpenSSL interoperability | All 18 parameter sets. Compared derived public keys and full SLH-DSA keys. Tested both directions for KEM and signatures, including implicit rejection and empty and 255-byte signature contexts. |
| SHRINCS | Ten pinned reference fixtures. Additional local comparisons accepted 23 reference signatures, matched three fixed-randomizer signatures exactly, and rejected 230 altered and 161 malformed cases. The pinned Python implementation accepted seven fresh WASM signatures and rejected their changed messages. |
| P2MR and libbitcoinpqc | Checked published commitment examples, malformed proofs, and the C project's ML-DSA-44 and SLH-DSA-SHA2-128s vectors. See the [pinned drafts and sources](BITCOIN.md). |
| Packed npm consumer | Offline installation, CommonJS, Node ESM, TypeScript declarations, browser exports and installed verifier. |
| Dependency and tooling checks | Clean install with lifecycle scripts disabled, npm audit, Cargo audit, ESLint and actionlint passed. Registry signatures verified for all 262 installed npm dependencies. Clippy completed with style and documentation warnings. |

### Browser runs

Playwright 1.66.1 launched actual headless engines. webpack 5.114.0 bundled the installed package using its browser exports. Each engine loaded WASM from a local HTTPS fixture under a restrictive [content security policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src). Each scenario ran in a new context.

| Engine | Crypto and inputs | Corrupt WASM | Unavailable randomness | Total passed |
| --- | ---: | ---: | ---: | ---: |
| Chromium 161.0.8219.4 | 354 | 4 | 17 | 375 |
| Firefox 162.0.1 | 354 | 4 | 17 | 375 |
| WebKit 27.2 | 354 | 4 | 17 | 375 |

The suite checks 162 NIST key generation cases, randomized KEM and signature operations, mutable arguments, altered inputs, both SHRINCS verification formats, P2MR and v1 recovery. Corrupt modules failed initialization. Simulated entropy failure rejected key generation, encapsulation and hedged signing. The invalid-module test checks error handling. A valid replacement WASM module still requires trusted asset delivery.

Reproduce the [browser and package tests](../CONTRIBUTING.md#browser-and-release-checks) using the same archive. [Playwright WebKit](https://playwright.dev/docs/browsers#webkit) differs from branded Safari. Mobile devices, other bundlers, browser extensions, and deployed CDN configurations were outside this run.

## Remaining release risks

- Obtain independent cryptographic and side-channel review before high-assurance deployment. No timing measurements, hardware fault tests or formal verification were performed. The [security model](SECURITY-MODEL.md) describes the limits of memory cleanup and delivery integrity.
- Keep [SHRINCS and P2MR](BITCOIN.md) restricted to offline experiments. The signer lacks fault-detection redundancy, persistent usage tracking and stateful signing. Authenticate complete private keys. Public-root checks cannot detect every change to a secret key. Never fund draft outputs.
- Enforce input size, request rate and concurrency limits outside the library. Cryptographic work may block the JavaScript thread and temporary copies increase memory use.
- Before a release, verify branch and tag protections, the authorized npm publisher and the reviewed commit. Check Linux, macOS and Windows CI for that commit. Local checks cannot establish hosted runner behavior or attest a future npm artifact.
