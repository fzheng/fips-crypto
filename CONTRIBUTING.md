# Contributing to fips-crypto

This document describes the development workflow for `fips-crypto`.

## Development Setup

### Prerequisites

1. Rust stable
   macOS/Linux: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
   Windows: install [rustup-init.exe](https://rustup.rs/)
2. WebAssembly target: `rustup target add wasm32-unknown-unknown`
3. `wasm-pack`: `cargo install wasm-pack --locked --version 0.14.0`
4. Use Node.js 26 for the full development suite, including native OpenSSL interoperability. Vitest 5 and fast-check 5 require a newer runtime than the published library, which still targets Node.js 20+.

For evidence generation use a POSIX system with Python 3.11+ and ReportLab. The [rebuild guide](docs/REPRODUCIBLE-BUILDS.md) lists the pinned release environment, Playwright setup and optional local scanners. A fresh checkout needs `cargo fetch --locked` before offline inventory tests.

### Getting Started

```bash
git clone https://github.com/<your-username>/fips-crypto.git
cd fips-crypto
npm ci --ignore-scripts
npm run build
npm test
```

Both distributions use TypeScript 7 for ESM, CommonJS and declaration output. The `typescript7` npm alias keeps the compiler separate from the TypeScript 5 API used by ESLint and the editor tests. Use `npm run build:ts` after building WASM. It selects the compiler explicitly because both packages provide a `tsc` command. The package smoke tests check installed declarations with both compilers.

## Common Commands

| Command | Description |
|---------|-------------|
| `npm run build` | Build Rust/WASM artifacts and TypeScript output |
| `npm test` | Run the Vitest suite |
| `npm run test:vectors` | Run the FIPS, libbitcoinpqc, SHRINCS and P2MR vector tests |
| `node examples/bitcoin-proposals.mjs` | Run the offline draft example |
| `npm run test:coverage` | Run tests with coverage |
| `npm run build:standards -- ./tmp` | Compile and pack a separate standards-only release |
| `npm run test:standards -- ./tmp/fips-crypto-standards-2.2.1.tgz` | Check its WASM exports, API isolation, types, providers and interoperability |
| `npm run test:security` | Test the workflow checks, inventory generators, package policy, scanner failures and evidence verification after building |
| `npm run security:evidence -- --rebuild` | Produce both tested archives and a local evidence ZIP from a clean checkout |
| `npm run security:verify -- ZIP FULL_TGZ STANDARDS_TGZ` | Check the bundle against the two archives. Add `--release` for tagged release evidence |
| `npm run test:pack` | Smoke-test the packed npm artifact |
| `npm run test:browser` | Test a packed installation in Chromium, Firefox and WebKit |
| `npm run test:interop` | Cross-check the 18 standard suites with Node.js 26 / OpenSSL |
| `npm run bench` | Run Vitest microbenchmarks |
| `npm run bench:cold` | Time import and first key generation in fresh Node processes. Add `-- --browser` for Chromium |
| `npm run bench:compare` | Compare warmed calls with Noble and native Node.js 26 |
| `npm run bench:bundle` | Measure JS, WASM and gzip bytes for each import using a packed install |
| `npm run lint` | Run ESLint |
| `npm run verify:integrity` | Verify local built artifact checksums |
| `cargo test` | Run Rust tests |

## GitHub Actions and branch syncs

CI and Security checks run on pushes and pull requests to `dev` and `main`. Push titles show the branch and commit. Pull request titles show the PR number and target branch. Scheduled scans, manual checks and tag releases have separate titles.

When you fast-forward `dev` to `main`, two short runs still appear in Actions. Each workflow checks its own successful `main` push for that exact commit and links to it in the run summary. CI can then skip the Rust and JavaScript matrices, including the Codecov upload. Security checks can independently skip CodeQL.

New commits, pull requests, force pushes and branch creation run the full applicable checks. A missing, ambiguous, pending or unsuccessful result, or a GitHub API error, also runs the affected checks. Select **Re-run all jobs** to force a fresh run after a sync. Scheduled and manual security scans always run as usual.

## Interoperability and compatibility

CI runs the JS suite with coverage on Node.js 22, 24 and 26 across Linux, macOS and Windows. The Linux Node.js 26 job runs the native interoperability and packed browser checks. The Node.js 20 compatibility job builds both archives on Node.js 26, switches to Node.js 20 and tests each offline installation. This includes 162 NIST key generation cases per archive, CommonJS and ESM imports, integrity checks and distribution-specific exports.

Pull requests enforce the same coverage thresholds as branch builds. Download `pull-request-coverage` from the CI run for the JSON report. Only pushes to `dev` and `main` upload coverage to Codecov, so contributors and Dependabot can run all PR checks without the upload secret.

Keep Vitest aligned with its coverage provider. Review the RustCrypto crates together when their shared digest traits change. After updating wasm-bindgen, test the generated loaders, the standards-only export list and both installed packages. Dependabot groups these related updates in [its configuration](https://github.com/fzheng/fips-crypto/blob/v2.2.1/.github/dependabot.yml).

After building, run both [interoperability examples](docs/INTEROPERABILITY.md) from the checkout.

```bash
node examples/node-ml-dsa.mjs
node examples/node-ml-kem.mjs
npm run test:interop
```

When changing a standard entry point, check the [2.x compatibility policy](SECURITY.md#maintenance-and-compatibility). Keep the ACVP key digests and parameter names consistent across explicit and auto initialization. Test successful calls, failed signature checks, implicit rejection and input errors separately. Use [the test-only import](docs/MIGRATION.md#deterministic-test-vectors) for new deterministic ML-KEM fixtures. Keep direct seeded calls limited to compatibility or internal implementation tests. Update [the API reference](docs/API.md), the byte format guide, API comments and migration guide alongside any relevant changes.

## Comparative benchmarks

Use Node.js 26 for the [comparison harness](docs/PERFORMANCE.md). After building, use `npm run bench:compare -- --smoke` for a quick correctness check or `npm run bench:compare` for a full measurement. Use `npm run bench:cold -- --smoke` for a quick first-use check. The Linux Node.js 26 job uploads raw JSON for warmed calls, bundle sizes and fresh Node.js and Chromium samples from both distributions. Report hardware, tool versions and workload with timing results. Keep all three provider APIs on the same parameter set and message, and check interoperability before timing.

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
npm run bench:cold -- --smoke "./$archive"
npm run bench:cold -- --smoke --browser "./$archive"
```

The package, browser and bundle commands install the archive offline with lifecycle scripts disabled. Without a path they pack the current distribution. The smoke test checks the version-pinned README links, runs the JavaScript quick starts and verifies one shared WASM file, the guides, the Node signing worker, the Bitcoin demo, the test helper and native examples on Node.js 26+. When changing the version, update README file links and installation examples together. Add `--interop` after the archive path to run OpenSSL checks against the installation. Both distributions run the [browser matrix](docs/INTEROPERABILITY.md#local-results-for-220).

The browser runner creates [production builds](docs/BROWSERS.md) with webpack, Vite and esbuild, then serves each through a local HTTPS fixture with a restrictive CSP. Each browser and bundler combination uses fresh contexts for metadata, normal operations, failed initialization, unavailable randomness and worker signing. A skipped asset, unexpected network request or engine launch failure fails the test. Keep the esbuild worker filename and its WASM copy step aligned with the guide.

The Node.js 26 Linux job rehearses both builds, tests, clean comparisons and [evidence generation](docs/SECURITY-ASSURANCE.md). CI evidence has a local profile. CodeQL, Clippy, dependency review, Dependabot and scheduled OpenSSF Scorecard checks complement release scans.

The release workflow accepts tags matching `v` plus the exact package version. It requires the [full release checks](docs/SUPPLY-CHAIN.md#how-the-release-is-produced) and verifies the manifest digest before attestation, npm publication and GitHub release creation. Review tag protections and the [trusted publisher](https://docs.npmjs.com/trusted-publishers/) settings before triggering a release. The [2.0.0 review record](docs/SECURITY-REVIEW.md) describes local results and remaining risks for that release.

Before tagging, move the relevant changes in `CHANGELOG.md` under a heading such as `## [2.1.1] - 2027-01-15`. After npm accepts the archive, a separate job creates the GitHub release for the existing tag. It includes both tarballs, security evidence, checksums, the npm link, matching changelog section and GitHub-generated notes. If the version has no changelog entry, GitHub still generates notes.

After the GitHub release, a read-only job [verifies the public npm package and README](docs/SUPPLY-CHAIN.md#automatic-npm-verification). It retries propagation delays every 30 seconds for up to 25 minutes. Run `npm run test:security` to exercise the retry and failure cases offline.

To recheck an existing release such as `v2.2.0`, use the separate [manual npm verification workflow](docs/SUPPLY-CHAIN.md#manual-npm-verification). It reads the authenticated GitHub release asset and has no publishing permissions.

If npm publication succeeded but a later job failed, inspect the failed step in the original Publish run. The release job checks all four assets and stops for review if a draft exists or a published file differs or is missing. Investigate any integrity or provenance mismatch before retrying. For a temporary failure, select **Re-run failed jobs** while the build artifact is available (seven days). This leaves successful jobs alone. Never rerun the publisher to fix a verification failure.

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
|   |-- providers.ts
|   |-- node.ts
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
|   |-- browser/
|   |-- unit/
|   `-- vectors/
|-- benchmarks/
|-- examples/
|-- docs/
|-- scripts/
|   `-- security/
`-- dist/
```

## Security

Security-related reports should follow the process in [SECURITY.md](SECURITY.md).
