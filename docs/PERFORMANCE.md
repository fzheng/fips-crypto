# Performance and download size

Choose the operations that dominate your workload. A service verifying release manifests has different costs from a browser that signs once after a cold start. The measurements below cover warmed Node.js calls and separately built browser assets. They do not measure startup, a network handshake or worker latency.

## Operation timings

**Median microseconds per call, lower is faster.** Measured on 20 December 2026 UTC on an Apple M2 Max, macOS arm64 (Darwin 27.2.0), Node.js 26.15.1 and OpenSSL 4.1.1. The local release build used Rust 1.97.1 and wasm-pack 0.14.0. Each row uses the same parameter set across all three providers.

| Algorithm | Operation | fips-crypto/auto 2.1.0 | @noble/post-quantum 0.8.0 | node:crypto |
| --- | --- | ---: | ---: | ---: |
| ML-KEM-768 | keygen | 45.3 | 48.5 | 35.1 |
| ML-KEM-768 | encapsulate | 46.7 | 52.5 | 23.3 |
| ML-KEM-768 | decapsulate | 56.3 | 66.3 | 34.8 |
| ML-DSA-65 | keygen | 149.2 | 201.0 | 107.4 |
| ML-DSA-65 | sign | 505.8 | 480.9 | 467.6 |
| ML-DSA-65 | verify | 136.5 | 183.5 | 94.4 |
| SLH-DSA-SHA2-128f | keygen | 2,001.2 | 988.1 | 175.5 |
| SLH-DSA-SHA2-128f | sign | 47,050.4 | 23,211.1 | 4,096.2 |
| SLH-DSA-SHA2-128f | verify | 2,867.8 | 1,473.9 | 262.6 |

Native Node.js had the lowest median in each row on this machine. Among the two portable implementations, `fips-crypto` had lower medians for ML-KEM and ML-DSA key generation and verification. Noble signed faster in both signature families and had smaller single-algorithm bundles. Small differences can change across runs. Test on your own hardware before budgeting capacity.

### What the harness measures

- The harness checks all nine provider pairings per parameter set before timing that set. Every signer must pass every verifier, and a changed message must fail. All KEM senders and recipients must agree on each shared secret.
- Each set uses a common disposable key for setup. Verification and decapsulation use the same signature or ciphertext across providers. Signing uses a 1,024-byte message and an empty context. Timed key generation, encapsulation and signing use the provider defaults with fresh randomness.
- The comparison calls the public auto API, Noble's JS API and synchronous [Node crypto](https://nodejs.org/api/crypto.html) APIs, awaiting each result. Node reuses native `KeyObject` values. The byte-oriented APIs include their normal input handling and copies. The comparison excludes initial WASM loading, setup, explicit result checks and caller cleanup.
- Each operation and provider warms up for at least 100 ms and three calls. The harness calibrates a fixed call count targeting 50 ms per batch, then rotates provider order across nine batches. The table gives the median of those nine batch means. These figures cannot establish constant-time behavior or provide a latency guarantee.

## Browser bundle sizes

Each row uses the full npm package or Noble in a separate production build using webpack 5.114.0 and an ES2022 target. Both providers use numeric module and chunk IDs assigned in build order to keep temporary paths from changing the results. The entry exports the named algorithm and initializer where necessary. The totals include every emitted JS chunk and WASM file, including lazy chunks. Gzip uses level 9 on each file separately. The last column repeats the same build against the published 2.0.2 archive. All sizes are **bytes**.

| Import | Exports retained | JS | WASM | Total | Gzip | 2.0.2 gzip |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `fips-crypto` | `init, ml_kem768` | 26,163 | 263,036 | 289,199 | 77,879 | 89,728 |
| `fips-crypto/auto` | `ml_kem768` | 26,513 | 263,036 | 289,549 | 78,008 | 90,415 |
| `fips-crypto/ml-kem` | `initMlKem, ml_kem768` | 25,705 | 263,036 | 288,741 | 77,814 | 88,854 |
| `fips-crypto/ml-dsa` | `initMlDsa, ml_dsa65` | 25,539 | 263,036 | 288,575 | 77,754 | 88,792 |
| `fips-crypto/slh-dsa` | `initSlhDsa, slh_dsa_sha2_128f` | 25,716 | 263,036 | 288,752 | 77,843 | 89,155 |
| `fips-crypto/bitcoin` | `shrincs, p2mr` | 27,801 | 263,036 | 290,837 | 78,728 | 89,770 |
| `fips-crypto/legacy` | `recoverV1KeyPair` | 24,675 | 263,036 | 287,711 | 77,518 | 88,561 |
| `@noble/post-quantum/ml-kem.js` | `ml_kem768` | 26,385 | 0 | 26,385 | 8,980 | — |
| `@noble/post-quantum/ml-dsa.js` | `ml_dsa65` | 26,672 | 0 | 26,672 | 9,516 | — |
| `@noble/post-quantum/slh-dsa.js` | `slh_dsa_sha2_128f` | 26,107 | 0 | 26,107 | 9,497 | — |

The ML-KEM-768 auto example fell from 373,869 to 289,549 bytes before compression and from 90,415 to 78,008 bytes with gzip. Build flags, compiler versions and embedded source paths may change the exact byte counts. The JS wrappers can drop unused algorithms. All cryptographic families still use one shared WASM asset. Do not add separate rows to estimate an application that imports multiple families. Reading metadata avoids a WASM request, and the [P2MR helpers](BITCOIN.md#p2mr-api) use Web Crypto.

The package also stores one copy of WASM for both Node.js and browsers. This reduces installation size separately from the browser savings. Node.js native crypto has no corresponding browser bundle. Actual transfer depends on bundler settings, caching and server compression.

### Full and standards-only builds

Both distributions include the [WASM provider client](PROVIDERS.md). Its allowlist can select any of the 18 algorithms at runtime, so this import retains more JavaScript than a single algorithm. The timing table above uses the direct byte API. It does not measure the provider client or an external signing device.

| Webpack output | Full | [Standards-only](STANDARDS-BUILD.md) |
| --- | ---: | ---: |
| WASM bytes before compression | 263,036 | 244,004 |
| `ml_kem768` from `/auto`, gzip bytes including WASM | 78,008 | 71,787 |
| `createClient, wasmProvider` from `/providers`, gzip bytes including WASM | 80,407 | 74,186 |

## Reproduce the comparison

Use a [built checkout](../CONTRIBUTING.md#getting-started) on Node.js 26 with the locked development dependencies. Run on a quiet machine. The benchmark imports Noble only as a development dependency.

```bash
npm run bench:compare
npm run bench:bundle
npm run --silent bench:compare -- --json > benchmarks/results/compare.json
npm run --silent bench:bundle -- --json > benchmarks/results/bundle.json
npm run build:standards -- ./tmp
npm run bench:bundle -- ./tmp/fips-crypto-standards-2.1.0.tgz
```

The full samples, batch counts, package versions and bundle measurements for these tables are in `benchmarks/reports/2.1.0/` in the source repository. Use `npm run bench:compare -- --smoke` for the same functional checks and one call per case without a performance threshold. For the broader parameter-set and Bitcoin microbenchmarks, run `npm run bench -- --run`.

On the development branch, the Vitest 5 microbenchmarks store measurements under each test's `benchmarks` field in the JSON report. To reproduce the CI artifact locally, run the following command after building.

```sh
npm run bench -- --run --reporter=default --reporter=json --outputFile.json=benchmarks/results/benchmark-results.json
```

To compare a local release archive or the previous public version, pass the archive path to the bundle harness. It installs the supplied archive offline with scripts disabled. The first command below downloads the baseline.

```bash
npm pack fips-crypto@2.0.2 --ignore-scripts
npm run bench:bundle -- ./fips-crypto-2.0.2.tgz
```

CI uploads the comparison JSON as `provider-and-bundle-comparison`. Shared runners vary in load. Use those reports to reproduce the setup and investigate changes, and avoid treating individual timings as release gates.
