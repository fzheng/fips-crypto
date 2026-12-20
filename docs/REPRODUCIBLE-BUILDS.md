# Rebuild and compare both packages

The [Publish workflow](https://github.com/fzheng/fips-crypto/blob/v2.1.0/.github/workflows/publish.yml) requires two byte-for-byte matches before publication. It compares each archive with a fresh build of the **same profile** on the same runner. The full npm archive and the [standards-only archive](STANDARDS-BUILD.md) intentionally differ. A second build on one runner can reveal stale files and path-dependent output. It cannot establish that the toolchain is trustworthy or that all systems produce the same bytes.

## Prepare a clean checkout

For an independent comparison, first [authenticate the release files and identify the source commit](SUPPLY-CHAIN.md). Keep the downloads outside the worktree. Use a fresh, disposable checkout of that commit with no local changes, build products or custom Cargo flags. Build scripts execute code from the checkout and the toolchain.

The release job uses Ubuntu 24.04, Node.js 26.15.1, Rust 1.97.1 and wasm-pack 0.14.0. Match the npm version, architecture and other tool versions in the authenticated `build-provenance.json`. Use the default Cargo home at `$HOME/.cargo` and paths without spaces for the shell commands below. Network access is needed for uncached dependencies and build tools.

```sh
git rev-parse HEAD
git status --porcelain
node --version
npm --version
rustup toolchain install 1.97.1 --profile minimal --target wasm32-unknown-unknown
export RUSTUP_TOOLCHAIN=1.97.1
cargo install wasm-pack --locked --version 0.14.0
cargo fetch --locked
npm ci --ignore-scripts
```

Check that Git reports the expected commit and an empty status. Keep both lockfiles unchanged. [npm ci](https://docs.npmjs.com/cli/v12/commands/npm-ci/) reinstalls the locked development dependencies. Cargo fetches the Rust dependencies recorded in `Cargo.lock`. The lockfiles do not pin the operating system, npm executable or every binary used by wasm-pack.

## Compare a rebuild to a release

From the repository root, put local outputs in a new directory. The full build [remaps source paths](https://doc.rust-lang.org/rustc/command-line-arguments.html#--remap-path-prefix-remap-source-paths-in-output). The standards build remaps its own temporary paths and compiles with Cargo default features disabled.

```sh
out=$(mktemp -d)
RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$PWD=/src" npm run build
npm pack --ignore-scripts --pack-destination "$out"
npm run build:standards -- "$out"
git diff --exit-code -- Cargo.lock package-lock.json
```

With verified release downloads in `../release`, run both comparisons in the same shell. Each `cmp` should return zero. The final command also checks that the rebuilt archive digests match the **release** evidence. It uses Python 3.11+ and the verifier from the trusted checkout.

```sh
cmp "$out/fips-crypto-2.1.0.tgz" ../release/fips-crypto-2.1.0.tgz
cmp "$out/fips-crypto-standards-2.1.0.tgz" ../release/fips-crypto-standards-2.1.0.tgz
npm run security:verify -- ../release/fips-crypto-2.1.0-security-evidence.zip \
  "$out/fips-crypto-2.1.0.tgz" "$out/fips-crypto-standards-2.1.0.tgz" --release
```

Investigate a mismatch before deployment. Check the source commit, line endings, lockfiles, npm version, wasm-bindgen and wasm-opt tools. Compare the WASM SHA-256 recorded in the build evidence, then the loader checksums, JavaScript, declarations, documentation and archive metadata. Matching just the WASM leaves the rest of the package unchecked.

## Repeat the automated build and test checks

For local evidence, install Python 3.11+ with ReportLab and the [Playwright browsers](https://playwright.dev/docs/browsers). On Debian or Ubuntu, the system Python package is `python3-reportlab`. Use the interpreter that has ReportLab installed. The Linux browser setup below may install system libraries.

```sh
python3 -c 'import reportlab'
node_modules/.bin/playwright install --with-deps --only-shell chromium firefox webkit
npm run security:evidence -- --rebuild --out ./security-evidence
npm run security:verify -- ./security-evidence/fips-crypto-2.1.0-security-evidence.zip \
  ./security-evidence/fips-crypto-2.1.0.tgz ./security-evidence/fips-crypto-standards-2.1.0.tgz
```

Choose a new or empty output directory. `--rebuild` requires a clean checkout, copies the [Git index](https://git-scm.com/docs/git-checkout-index) into a temporary directory, runs a fresh npm install from the lockfile and compares both archive pairs. The evidence records the comparison in `build-provenance.json` under `rebuild`. The test matrix includes the [browser builds](BROWSERS.md), packed consumers and [Node.js interoperability checks](INTEROPERABILITY.md).

For local scan coverage, add `--advisories --malware` to the evidence command. This requires cargo-audit, network access for npm, RustSec and OSV, and ClamAV with current signatures. See the [supply-chain guide](SUPPLY-CHAIN.md) for scope. Omitted scans are marked `not_run`. Local evidence has the `local` profile even when all checks run. The tag workflow requires every check and produces separate GitHub attestations. The evidence ZIP itself contains timestamps, run details and scan metadata, so its bytes vary across runs.
