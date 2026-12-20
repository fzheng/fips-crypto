# Contributing to fips-crypto

This document describes the development workflow for `fips-crypto`.

## Development Setup

### Prerequisites

1. Rust stable
   macOS/Linux: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
   Windows: install [rustup-init.exe](https://rustup.rs/)
2. WebAssembly target: `rustup target add wasm32-unknown-unknown`
3. `wasm-pack`: `cargo install wasm-pack --locked --version 0.14.0`
4. Use Node.js 26 for the full development suite, including native OpenSSL interoperability. The published library targets Node.js 20+.

### Getting Started

```bash
git clone https://github.com/<your-username>/fips-crypto.git
cd fips-crypto
npm ci --ignore-scripts
npm run build
npm test
```

## Common Commands

| Command | Description |
|---------|-------------|
| `npm run build` | Build Rust/WASM artifacts and TypeScript output |
| `npm test` | Run the Vitest suite |
| `npm run test:vectors` | Run the FIPS, libbitcoinpqc, SHRINCS and P2MR vector tests |
| `node examples/bitcoin-proposals.mjs` | Run the offline draft example |
| `npm run test:coverage` | Run tests with coverage |
| `npm run test:pack` | Smoke-test the packed npm artifact |
| `npm run test:browser` | Test a packed installation in Chromium, Firefox and WebKit |
| `npm run test:interop` | Cross-check the 18 standard suites with Node.js 26 / OpenSSL |
| `npm run bench` | Run Vitest microbenchmarks |
| `npm run bench:compare` | Compare warmed calls with Noble and native Node.js 26 |
| `npm run bench:bundle` | Measure JS, WASM and gzip bytes for each import using a packed install |
| `npm run lint` | Run ESLint |
| `npm run verify:integrity` | Verify local built artifact checksums |
| `cargo test` | Run Rust tests |

## Interoperability and compatibility

CI runs the JS suite on Node.js 22, 24 and 26 across Linux, macOS and Windows, plus a Linux compatibility job on the minimum Node.js 20. The Linux Node.js 26 job runs the native interoperability and packed browser checks. Use Node.js 26 locally for the full suite.

After building, run both [interoperability examples](docs/INTEROPERABILITY.md) from the checkout.

```bash
node examples/node-ml-dsa.mjs
node examples/node-ml-kem.mjs
npm run test:interop
```

When changing a standard entry point, check the [2.x compatibility policy](SECURITY.md#maintenance-and-compatibility). Keep the ACVP key digests and parameter names consistent across explicit and auto initialization. Test successful calls, failed signature checks, implicit rejection and input errors separately. Update the byte format guide, API comments and migration guide alongside any relevant changes.

## Comparative benchmarks

Use Node.js 26 for the [comparison harness](docs/PERFORMANCE.md). After building, use `npm run bench:compare -- --smoke` for a quick correctness check or `npm run bench:compare` for a full measurement. The Linux Node.js 26 job uploads raw JSON for both comparisons. Report hardware, tool versions and workload with timing results. Keep all three provider APIs on the same parameter set and message, and check interoperability before timing.

## Browser and release checks

After building, install the pinned Playwright engines. Linux hosts may need the [Playwright system dependencies](https://playwright.dev/docs/browsers#install-system-dependencies) as well. To test exactly one tarball, run the following commands from the repository root in a POSIX shell.

```bash
node_modules/.bin/playwright install --only-shell chromium firefox webkit
npm run test:interop
npm run bench:compare -- --smoke
npm run verify:integrity
archive=$(npm pack --ignore-scripts --silent)
npm run test:pack -- "./$archive"
npm run test:browser -- "./$archive"
npm run bench:bundle -- "./$archive"
```

The package, browser and bundle commands install the archive offline with lifecycle scripts disabled. Without a path they pack the current distribution. The smoke test checks for one WASM file, the guides, the Node signing worker, the Bitcoin demo and both native examples on Node.js 26+. The broader interoperability suite runs against the built checkout.

The browser runner creates [production builds](docs/BROWSERS.md) with webpack, Vite and esbuild, then serves each through a local HTTPS fixture with a restrictive CSP. Each browser and bundler combination uses fresh contexts for metadata, normal operations, failed initialization, unavailable randomness and worker signing. A skipped asset, unexpected network request or engine launch failure fails the test. Keep the esbuild worker filename and its WASM copy step aligned with the guide.

The release workflow accepts tags matching `v` plus the exact package version. It tests one archive, uploads it, then checks its SHA-256 in a separate OIDC job. Review tag protections and the [trusted publisher](https://docs.npmjs.com/trusted-publishers/) settings before triggering a release. The [2.0.0 review record](docs/SECURITY-REVIEW.md) describes local results and remaining risks for that release.

Before tagging, move the relevant changes in `CHANGELOG.md` under a heading such as `## [2.1.1] - 2027-01-15`. After npm accepts the archive, a separate job creates the GitHub release for the existing tag. It includes the npm link, archive digest, matching changelog section and GitHub-generated notes. If the version has no changelog entry, GitHub still generates notes.

If only the GitHub release fails, select **Re-run failed jobs** in the original Publish run to avoid publishing to npm again. The job leaves published releases unchanged and stops for review if a draft already exists.

## Pull Request Checklist

1. `npm run build`
2. `npm test`
3. Run the browser and release checks for crypto or packaging changes
4. `cargo test --locked` and `cargo test --locked --release` for Rust changes
5. `npm run lint`

## Process

1. Fork the repository.
2. Create a feature branch from `dev`.
3. Make the change.
4. Run the relevant checks.
5. Open a pull request against `dev`.

For larger changes, open an issue first.

## Cryptographic Changes

Changes to `rust/src/` need extra care:

- Reference the relevant FIPS algorithm or the exact Bitcoin draft revision. Keep draft algorithms and recovery out of the FIPS entry points.
- Preserve constant-time structure in security-critical paths.
- Zeroize secret material and sensitive intermediate buffers where practical.
- Add independent-vector or cross-implementation coverage when changing algorithm behavior.
- Avoid dependency changes unless there is a clear need.

### Independent fixtures

- NIST ACVP and libbitcoinpqc fixtures carry their pinned upstream revisions and license notices in `tests/vectors/`. Use public test inputs only. Check external output bytes or their digests in addition to testing local round trips.
- The BIP 360 construction cases cite the versioned vector file in `tests/unit/p2mr.test.ts`.
- To reproduce the local SHRINCS fixtures, save the [pinned Python reference](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/impl/shrincs.py) as plain source with LF endings. Review it before running. Use Python 3.10 or later. The generator verifies the file digest before loading it.

```bash
python3 scripts/generate-shrincs-vectors.py /path/to/shrincs.py
npm run test:vectors
```

When changing draft revisions, review key formats, message binding, signature limits and negative cases. Update [Bitcoin documentation](docs/BITCOIN.md), the fixture generator and its pinned digest together. Avoid real keys, real funds and caller-managed one-time counters. Preserve the v1 recovery fixtures across upgrades.

The workspace `Cargo.lock` records the dependency versions used for the npm WASM build. After a wasm-bindgen upgrade, check that web and Node builds produce identical bytes and that the Node integrity guard runs before instantiation. Inspect the web initializer and re-run all browser and archive checks.

## Project Structure

```text
fips-crypto/
|-- rust/src/
|   |-- ml_kem/
|   |-- ml_dsa/
|   |-- slh_dsa/
|   |-- shrincs/
|   `-- primitives/
|-- src/
|   |-- index.ts
|   |-- auto.ts
|   |-- bitcoin.ts
|   |-- p2mr.ts
|   |-- legacy.ts
|   |-- wasm.ts
|   |-- bytes.ts
|   |-- ml-kem.ts
|   |-- ml-dsa.ts
|   |-- slh-dsa.ts
|   `-- types.ts
|-- tests/
|   |-- unit/
|   `-- vectors/
|-- benchmarks/
|-- examples/
|-- docs/
|-- scripts/
`-- dist/
```

## Security

Security-related reports should follow the process in [SECURITY.md](SECURITY.md).
