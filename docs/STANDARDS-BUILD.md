# fips-crypto standards-only build

Use this separate archive when policy excludes experimental Bitcoin code and version 1.0.0 seed recovery from deployed software. It contains a smaller WebAssembly module built specifically for the 18 ML-KEM, ML-DSA and SLH-DSA parameter sets. It carries no FIPS 140 validation. An application requiring a validated cryptographic module must check the actual provider, configuration and deployment environment.

| Included | Omitted |
| --- | --- |
| Package root, `/auto`, `/ml-kem`, `/ml-dsa`, `/slh-dsa` | `/bitcoin`, `/legacy`, `/testing` |
| `/providers`, Node.js 26+ adapter at `/node` | SHRINCS, P2MR, version 1.0.0 seed mappings |
| Browser and Node loaders, integrity verifier, declarations | Optional entry points and their implementation files |

Selecting a subpath in the regular npm package still uses the full binary. This archive retains the package name `fips-crypto` and version so existing standard imports work. Its manifest contains `"fipsCryptoProfile": "standards"` and `"private": true` to prevent accidental publication to npm.

Both distributions support standard key recovery via `keygen(seed)` and retain the deprecated two-argument ML-KEM encapsulation overload through 2.x. Omitting `/testing` removes the named test helper only. Use the [provider client](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/PROVIDERS.md) for a seed-free interface. See [2.2.x migration steps](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/MIGRATION.md#upgrading-to-220).

## Install a verified release

After the [GitHub release](https://github.com/fzheng/fips-crypto/releases) is published, download the archive and check its [GitHub attestation](https://cli.github.com/manual/gh_attestation_verify) before installing it.

```sh
gh release download v2.2.1 --repo fzheng/fips-crypto --pattern fips-crypto-standards-2.2.1.tgz
gh attestation verify ./fips-crypto-standards-2.2.1.tgz \
  --repo fzheng/fips-crypto --source-ref refs/tags/v2.2.1 \
  --signer-workflow fzheng/fips-crypto/.github/workflows/publish.yml
```

Stop on a verification failure. Review the [supply-chain guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/SUPPLY-CHAIN.md) for evidence and digest checks. Install in the consuming application.

```sh
npm install --ignore-scripts ./fips-crypto-standards-2.2.1.tgz
node node_modules/fips-crypto/dist/verify-integrity.cjs
npm ls fips-crypto --all
```

Keep the archive at the recorded path for `npm ci`, or mirror those exact bytes in a trusted repository. Commit the lockfile. Review its resolved locations and integrity hashes for **every** copy of `fips-crypto`. A transitive dependency can still bring in the full package. A name or version check alone cannot distinguish the two builds. The integrity verifier checks the WASM and its loaders after installation. It assumes the verifier and embedded hashes are trusted.

```js
import { ml_dsa65 } from 'fips-crypto/auto';

const { publicKey, secretKey } = await ml_dsa65.keygen();
try {
  const message = new TextEncoder().encode('standards build smoke test');
  const signature = await ml_dsa65.sign(secretKey, message);
  if (!await ml_dsa65.verify(publicKey, message, signature)) throw new Error('Verification failed');
} finally {
  secretKey.fill(0); // Best effort only. The runtime can retain copies.
}
```

See the [provider guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/PROVIDERS.md) for explicit selection and key ownership. A custom provider is application code outside this archive. Review its behavior separately.

## Build and test from the repository

Use the release toolchain from the [build guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/REPRODUCIBLE-BUILDS.md). Run these commands from a trusted source checkout.

```sh
npm ci --ignore-scripts
cargo test --locked --release --no-default-features
npm run build:standards -- ./tmp
npm run test:standards -- ./tmp/fips-crypto-standards-2.2.1.tgz
npm run test:browser -- ./tmp/fips-crypto-standards-2.2.1.tgz
```

The build uses a clean temporary directory, Cargo `--no-default-features` to exclude `bitcoin` and `legacy`, and an explicit list of TypeScript modules. It leaves the regular build untouched. The archive tests inspect WASM exports, reject excluded imports in CommonJS, ESM and TypeScript, verify the installed files, and run native OpenSSL interoperability checks on Node.js 26+. Install the [browser test prerequisites](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/BROWSERS.md) before the last command.
