# Performance and download size

A browser signing one document pays for the download, initialization and signing. A long-running verification service pays the initialization cost once. Measure those parts separately before choosing a provider.

All 2.2.0 results below were measured on 20 December 2026 UTC on one Apple M2 Max, macOS arm64 (Darwin 27.2.0), Node.js 26.15.1, OpenSSL 4.1.1, Rust 1.97.1 and wasm-pack 0.14.0. [Raw samples and package versions](https://github.com/fzheng/fips-crypto/tree/v2.2.0/benchmarks/reports/2.2.0) are in the source repository.

## Cold start

Each row covers 30 independent loads of the installed `fips-crypto/auto` module and one fresh-randomness key generation per load. Times are **milliseconds, p50 / p95**. Reported totals come from the elapsed time in each trial. Adding two percentiles can give a different result.

| Runtime | Distribution | First key pair | Import | First call incl. WASM | Combined |
| --- | --- | --- | ---: | ---: | ---: |
| Node.js | Full | ML-DSA-65 | 2.23 / 2.50 | 6.62 / 7.22 | 8.89 / 9.69 |
| Node.js | Full | ML-KEM-768 | 2.24 / 2.53 | 6.05 / 6.83 | 8.37 / 9.26 |
| Node.js | Standards | ML-DSA-65 | 2.18 / 2.47 | 6.37 / 6.73 | 8.67 / 9.01 |
| Node.js | Standards | ML-KEM-768 | 2.19 / 2.48 | 6.10 / 6.48 | 8.31 / 8.77 |
| Chromium | Full | ML-DSA-65 | 1.90 / 2.20 | 5.60 / 5.90 | 7.50 / 8.10 |
| Chromium | Full | ML-KEM-768 | 2.00 / 2.40 | 5.30 / 5.90 | 7.30 / 8.10 |
| Chromium | Standards | ML-DSA-65 | 1.90 / 2.20 | 5.30 / 5.80 | 7.20 / 7.70 |
| Chromium | Standards | ML-KEM-768 | 1.90 / 2.40 | 5.10 / 5.60 | 7.10 / 7.80 |

- **Import** starts immediately before dynamic import and ends when the module resolves. **First call** spans the next `keygen()`, including loading and initializing the shared WASM binary. Validation of the returned lengths and key cleanup happen after timing.
- Node.js uses a fresh process per trial with the module compile cache disabled. Chromium 161.0.8219.4 uses a fresh context in one browser per trial and a minified esbuild 0.28.2 module with both algorithms. Playwright serves the JS and WASM from memory via HTTPS routes and checks for one WASM request per page.
- Trials alternate algorithm order. The harness uses nearest-rank percentiles on each set of 30 observations. It records timings only. Installation, bundling, process launch, page creation, actual network transfer and worker startup are excluded. OS and engine caches can be warm. Browser results include local request routing and have limited timer precision. Measure real delivery on your deployment path.

## Operation timings

**Warmed median microseconds per call, lower is faster.** This comparison uses the full package. It measures direct byte API calls. Initialization, provider clients and remote devices are outside its scope.

| Algorithm | Operation | fips-crypto/auto 2.2.0 | @noble/post-quantum 0.8.0 | node:crypto |
| --- | --- | ---: | ---: | ---: |
| ML-KEM-768 | keygen | 38.4 | 48.4 | 34.7 |
| ML-KEM-768 | encapsulate | 39.7 | 52.6 | 22.9 |
| ML-KEM-768 | decapsulate | 49.4 | 67.7 | 35.1 |
| ML-DSA-65 | keygen | 124.6 | 205.0 | 108.1 |
| ML-DSA-65 | sign | 430.9 | 536.5 | 468.1 |
| ML-DSA-65 | verify | 114.4 | 186.5 | 96.0 |
| SLH-DSA-SHA2-128f | keygen | 1,935.2 | 997.5 | 178.7 |
| SLH-DSA-SHA2-128f | sign | 44,746.4 | 23,373.1 | 4,102.5 |
| SLH-DSA-SHA2-128f | verify | 2,770.8 | 1,498.3 | 265.8 |

Native Node.js had the lowest median in eight rows. WASM had the lowest median for ML-DSA-65 signing in this run. Small differences can change across runs. Choose the parameter set your protocol requires and measure your workload.

**SLH-DSA signing is the largest gap.** The SHA2-128f case took about 44.75 ms in WASM, 23.37 ms in Noble and 4.10 ms in native Node.js. [FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf) signing performs many hashes for FORS and the hypertree. These warmed measurements rule out initial WASM loading as the explanation. They do not isolate the cost of each implementation's hashing, memory operations or runtime. Check native support for a Node.js signing service. In a browser, [use a worker](BROWSERS.md) to keep the main thread responsive and measure queueing separately.

### What the harness measures

- The harness checks all nine provider pairings per parameter set before timing that set. Every signer must pass every verifier, and a changed message must fail. All KEM senders and recipients must agree on each shared secret.
- Each set uses a common disposable key for setup. Verification and decapsulation use the same signature or ciphertext across providers. Signing uses a 1,024-byte message and an empty context. Timed key generation, encapsulation and signing use the provider defaults with fresh randomness.
- The comparison calls the public auto API, Noble's JS API and synchronous [Node crypto](https://nodejs.org/api/crypto.html) APIs, awaiting each result. Node reuses native `KeyObject` values. The byte-oriented APIs include their normal input handling and copies. The comparison excludes initial WASM loading, setup, explicit result checks and caller cleanup.
- Each operation and provider warms up for at least 100 ms and three calls. The harness calibrates a fixed call count targeting 50 ms per batch, then rotates provider order across nine batches. The table gives the median of those nine batch means. These figures cannot establish constant-time behavior or provide a latency guarantee.

## Browser bundle sizes

Each row is a separate production build with webpack 5.114.0 and an ES2022 target. The harness assigns numeric module and chunk IDs in build order, retains the listed exports and counts **bytes** across all emitted JS and WASM files including lazy chunks. Each file is gzipped separately at level 9. The last column is the [earlier 2.1.0 measurement](https://github.com/fzheng/fips-crypto/blob/v2.1.0/benchmarks/reports/2.1.0/bundle-2.1.0.json).

| Import | Exports retained | JS | WASM | Total | Gzip | 2.1.0 gzip |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `fips-crypto` | `init, ml_kem768` | 31,434 | 360,987 | 392,421 | 83,711 | 77,879 |
| `fips-crypto/auto` | `ml_kem768` | 31,784 | 360,987 | 392,771 | 83,840 | 78,008 |
| `fips-crypto/ml-kem` | `initMlKem, ml_kem768` | 30,976 | 360,987 | 391,963 | 83,646 | 77,814 |
| `fips-crypto/ml-dsa` | `initMlDsa, ml_dsa65` | 30,810 | 360,987 | 391,797 | 83,586 | 77,754 |
| `fips-crypto/slh-dsa` | `initSlhDsa, slh_dsa_sha2_128f` | 30,987 | 360,987 | 391,974 | 83,675 | 77,843 |
| `fips-crypto/bitcoin` | `shrincs, p2mr` | 33,072 | 360,987 | 394,059 | 84,560 | 78,728 |
| `fips-crypto/legacy` | `recoverV1KeyPair` | 29,946 | 360,987 | 390,933 | 83,350 | 77,518 |
| `@noble/post-quantum/ml-kem.js` | `ml_kem768` | 26,385 | 0 | 26,385 | 8,980 | 8,980 |
| `@noble/post-quantum/ml-dsa.js` | `ml_dsa65` | 26,672 | 0 | 26,672 | 9,516 | 9,516 |
| `@noble/post-quantum/slh-dsa.js` | `slh_dsa_sha2_128f` | 26,107 | 0 | 26,107 | 9,497 | 9,497 |
| `fips-crypto/providers` | `createClient, wasmProvider` | 44,409 | 360,987 | 405,396 | 86,239 | 80,407 |
| `fips-crypto/testing` | `encapsulateDeterministicForTests` | 34,138 | 360,987 | 395,125 | 84,141 | — |

The ML-KEM-768 auto build rose from 78,008 to 83,840 gzip bytes (+5,832). The uncompressed shared WASM grew from 263,036 to 360,987 bytes and the JS grew by 5,271 bytes. This comparison spans the [Rust and binding updates](DEPENDENCIES.md). It cannot assign the change to a single dependency. The test helper has a separate import and is absent from the application entry points.

All families share one WASM file within a distribution. Avoid adding separate rows to estimate a multi-algorithm app. Reading metadata avoids a WASM request. [P2MR](BITCOIN.md#p2mr-api) uses Web Crypto. Actual transfer depends on caching, server compression and bundler settings. Native Node.js has no corresponding browser bundle.

### Full and standards-only builds

Both profiles include the [WASM provider client](PROVIDERS.md). Its allowlist can select any of the 18 standard algorithms at runtime, so this import retains more JavaScript than a single algorithm.

| Webpack output | Full | [Standards-only](STANDARDS-BUILD.md) |
| --- | ---: | ---: |
| WASM bytes before compression | 360,987 | 337,387 |
| `ml_kem768` from `/auto`, gzip bytes including WASM | 83,840 | 76,867 |
| `createClient, wasmProvider` from `/providers`, gzip bytes including WASM | 86,239 | 79,266 |

## Reproduce the comparison

Use a [built checkout](../CONTRIBUTING.md#getting-started) on Node.js 26 with the locked development dependencies. Use a quiet machine and [install Playwright Chromium](../CONTRIBUTING.md#browser-and-release-checks) for the browser command. Noble is a development dependency.

```bash
npm run bench:cold
npm run bench:cold -- --browser
npm run bench:compare
npm run bench:bundle
```

For a particular build, pass a local npm archive to the cold-start or bundle command. Each uses a temporary offline install with lifecycle scripts disabled. With no archive, each packs the current build. The warmed comparison uses the built checkout directly.

```bash
npm run build:standards -- ./tmp
archive=./tmp/fips-crypto-standards-2.2.1.tgz
npm run --silent bench:cold -- --json "$archive" > benchmarks/results/cold-standards.json
npm run --silent bench:cold -- --browser --json "$archive" > benchmarks/results/cold-browser-standards.json
npm run --silent bench:bundle -- --json "$archive" > benchmarks/results/standards.json
npm run --silent bench:compare -- --json > benchmarks/results/compare.json
```

For a quick check, add `--smoke` to a cold-start or warmed comparison command, for example `npm run bench:cold -- --smoke --browser`. Cold smoke mode runs once per algorithm and omits percentiles. CI uploads the JSON reports as `provider-and-bundle-comparison`. Shared runners vary in load. Timing is never a pass threshold.

For broader parameter-set and Bitcoin microbenchmarks, Vitest stores measurements in each test's `benchmarks` field. Reproduce the CI report with the following command.

```bash
npm run bench -- --run --reporter=default --reporter=json --outputFile.json=benchmarks/results/benchmark-results.json
```
