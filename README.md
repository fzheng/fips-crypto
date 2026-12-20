# fips-crypto

**Post-quantum cryptography (PQC) for JavaScript and TypeScript.** Sign a release manifest, establish a shared secret and check whether the new keys and signatures fit your application. Use the same API in Node.js and browser builds.

[![npm version](https://img.shields.io/npm/v/fips-crypto.svg)](https://www.npmjs.com/package/fips-crypto)
[![CI](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/fips-crypto.svg)](https://github.com/fzheng/fips-crypto/blob/main/LICENSE)

[Quick start](#quick-start) · [Government assurance](docs/GOVERNMENT.md) · [Plan a migration](#plan-a-post-quantum-migration) · [Node.js interoperability](#exchange-keys-and-signatures-with-nodejs) · [Bitcoin experiments](#bitcoin-post-quantum-research) · [Providers](#choose-a-cryptographic-provider) · [Benchmarks](#performance-and-bundle-size) · [Workers](#sign-in-a-worker) · [Test results](#validation-and-testing) · [API](#api)

- **Migrating an application?** [Check signature sizes](#will-the-signature-fit-in-a-4-kib-field), [plan a hybrid rollout](docs/MIGRATION.md#hybrid-migration) or [try ML-KEM](#establish-a-shared-secret). We [tested all 18 ML-KEM, ML-DSA and SLH-DSA parameter sets against OpenSSL](docs/INTEROPERABILITY.md#local-results-for-210).
- **Evaluating software for an agency?** Use the [Government Security Assurance Center](docs/GOVERNMENT.md) to verify the release, inspect software and cryptography inventories and pilot a [standards-only build](docs/STANDARDS-BUILD.md).
- **Building Bitcoin tooling?** [Run the offline demo](#bitcoin-post-quantum-research) to verify SHRINCS signatures and P2MR proofs with `fips-crypto/bitcoin`.

> **FIPS scope** — The standard API implements [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) algorithms. This package has no [FIPS 140-2 or 140-3 module validation](https://csrc.nist.gov/projects/cryptographic-module-validation-program). Where validation is required, use it for evaluation only.

## Quick start

Use `fips-crypto` when Node.js and browser code need the same byte-level API. The package includes prebuilt WebAssembly compiled from Rust, TypeScript declarations and **zero runtime npm dependencies**. See the [Rust and build dependencies](docs/DEPENDENCIES.md). For a Node-only application with keys already managed by OpenSSL, check [native crypto support](https://nodejs.org/api/crypto.html) first. Keeping private keys in their existing provider can simplify deployment.

Version 2.1.0 includes [webpack, Vite and esbuild recipes](docs/BROWSERS.md), signing workers for both runtimes and [comparisons with Noble and native Node.js](docs/PERFORMANCE.md). Existing 2.x keys and imports still work. Browser users should review the [asset migration notes](docs/MIGRATION.md#upgrading-a-browser-build).

Run the ML-DSA-65 demo in a new **Node.js 20+** project.

```bash
npm install fips-crypto@2
node ./node_modules/fips-crypto/examples/digital-signatures.mjs
```

The [demo](https://github.com/fzheng/fips-crypto/blob/main/examples/digital-signatures.mjs) generates a fresh key pair. Verification passes for the original message and fails for a changed message or the wrong signing context.

**Upgrading from 1.0.0?** Read the [seed recovery and buffer reuse guide](docs/MIGRATION.md#upgrading-from-100-to-200) before upgrading. Version 2 changes how all ML-KEM sets and ML-DSA-44/87 derive keys from seeds. Existing valid expanded keys remain usable.

### Sign a release manifest

Save this as `manifest.mjs` and run `node manifest.mjs`. The context ties the signature to this use of the key. A verifier needs the same context, the exact bytes and a trusted public key.

```js
import { ml_dsa65 } from 'fips-crypto/auto';

const utf8 = new TextEncoder();
const manifest = utf8.encode('{"release":"2.1.0"}');
const context = utf8.encode('example.org/release-manifest/v1');
const { publicKey, secretKey } = await ml_dsa65.keygen();

try {
  const signature = await ml_dsa65.sign(secretKey, manifest, context);
  console.log(await ml_dsa65.verify(publicKey, manifest, signature, context)); // true
  console.log(signature.byteLength); // 3309
} finally {
  secretKey.fill(0);
}
```

### Will the signature fit in a 4 KiB field?

The 3,309-byte ML-DSA-65 signature fits as raw bytes. Base64 expands it to **4,412 bytes** in UTF-8, over the 4,096-byte limit even before you add JSON or metadata.

Save this as `sizes.mjs`, set `limit` to your field size in bytes and run `node sizes.mjs`. You can read the algorithm parameters before loading WebAssembly or generating any keys.

```js
import { ml_dsa44, ml_dsa65, ml_dsa87 } from 'fips-crypto/auto';

const limit = 4096;
for (const { params } of [ml_dsa44, ml_dsa65, ml_dsa87]) {
  const base64Bytes = 4 * Math.ceil(params.signatureBytes / 3);
  console.log(params.name, base64Bytes, base64Bytes <= limit ? 'fits' : 'too large');
}
```

If a signature exceeds the limit, revisit the field size or encoding. Follow your protocol's security requirements when selecting a parameter set.

## Plan a post-quantum migration

[OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf) directs U.S. federal agencies to prioritize critical IT for post-quantum migration. It excludes national security systems. [NIST's transition guidance](https://csrc.nist.gov/pubs/ir/8547/final) highlights interoperability, key sizes and performance. Start with one exchange between two components you can test.

| What your application does today | What to prototype | What to measure |
| --- | --- | --- |
| Negotiates X25519 in TLS 1.3 | [X25519MLKEM768 in your TLS stack](docs/MIGRATION.md#hybrid-migration) | Do both peers negotiate the hybrid group? Can proxies handle the larger handshake? |
| Evaluates a KEM for an application protocol | [ML-KEM-768](#establish-a-shared-secret) | Can the exchange carry a 1,184-byte public key and a 1,088-byte ciphertext? |
| Signs artifacts or messages with RSA or ECDSA | [ML-DSA-65](#sign-a-release-manifest) | Can every verifier read the encoded signature and reproduce the signed bytes? |
| Needs a stateless hash-based signature option | [SLH-DSA](#compare-hash-based-signatures) | How much signing time can you trade for smaller signatures? |

The library provides individual cryptographic operations. Use a protocol implementation for TLS, hybrid key agreement or composite signatures. Follow its rules for combining secrets, authenticating the negotiation and handling fallback. [Plan a staged rollout](docs/MIGRATION.md#hybrid-migration) before changing either peer.

### Establish a shared secret

Save this as `exchange.mjs` and run `node exchange.mjs` to test both sides of ML-KEM-768 in one process. In a protocol, the sender gets an authenticated copy of the recipient's public key and sends back the ciphertext. Each side keeps its own copy of the shared secret private.

```js
import { timingSafeEqual } from 'node:crypto';
import { ml_kem768 } from 'fips-crypto/auto';

const { publicKey, secretKey } = await ml_kem768.keygen();
let sender, recovered;
try {
  sender = await ml_kem768.encapsulate(publicKey);
  recovered = await ml_kem768.decapsulate(secretKey, sender.ciphertext);
  console.log(timingSafeEqual(sender.sharedSecret, recovered)); // true
} finally {
  secretKey.fill(0);
  sender?.sharedSecret.fill(0);
  recovered?.fill(0);
}
```

ML-KEM establishes a 32-byte secret. Use a reviewed protocol for peer authentication, key derivation and authenticated encryption of your data. An altered ciphertext of the expected length can still produce a secret through implicit rejection. Successful decapsulation alone cannot authenticate the exchange. See [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).

### Compare hash-based signatures

The [SLH-DSA example](https://github.com/fzheng/fips-crypto/blob/main/examples/hash-based-signatures.mjs) times signing and verification and prints signature sizes. The same `keygen`, `sign` and `verify` calls work for both ML-DSA and SLH-DSA.

```bash
node ./node_modules/fips-crypto/examples/hash-based-signatures.mjs
```

To compare two variants at the same security level, replace `ml_dsa65` throughout `manifest.mjs` with `slh_dsa_sha2_192s`, then `slh_dsa_sha2_192f`. Expect a 16,224-byte signature from the smaller variant and 35,664 bytes from the faster-signing variant.

### Before rollout

1. **Inventory both ends.** Record the protocol version, key format, signing context, storage limits and every system that reads old data.
2. **Test both directions.** Exchange test messages with your peer implementation. Check valid and altered inputs, encoded sizes, latency and memory on target devices.
3. **Plan the transition.** Authenticate version and algorithm choices, test key rotation and preserve the ability to verify old signatures or decrypt stored data. Review the [security model](docs/SECURITY-MODEL.md) and deployment requirements before using live keys.

## Exchange keys and signatures with Node.js

Run these examples from **2.0.2 or later** on **Node.js 26+** with OpenSSL support for the algorithms. Each example checks both directions with disposable keys.

```bash
node ./node_modules/fips-crypto/examples/node-ml-dsa.mjs
node ./node_modules/fips-crypto/examples/node-ml-kem.mjs
```

- [ML-DSA-65](examples/node-ml-dsa.mjs) verifies a Node signature, rejects a changed context and has Node verify a signature from WASM.
- [ML-KEM-768](examples/node-ml-kem.mjs) checks that Node and WASM recover the same secret when each takes a turn as recipient.

The standard API expects raw `Uint8Array` values. For example, parse an ML-DSA-65 SPKI key with Node, confirm the algorithm and export its 1,952 raw public bytes. See the [byte formats and key import guide](docs/INTEROPERABILITY.md) for PEM, DER, PKCS#8, JWK, COSE and seed handling.

## Bitcoin post-quantum research

Test a hash-based signature and a Pay-to-Merkle-Root (P2MR) script commitment in Node.js 20+. The full npm package includes `fips-crypto/bitcoin` for offline research with specific draft revisions. The standards-only archive omits these APIs.

> **Use disposable keys only. Never use wallet keys or send bitcoin to these outputs.** These experiments provide no protection for live funds.

```bash
npm install fips-crypto@2
node ./node_modules/fips-crypto/examples/bitcoin-proposals.mjs
```

The [demo source](https://github.com/fzheng/fips-crypto/blob/main/examples/bitcoin-proposals.mjs) shows two independent checks.

| Draft implemented | What you can test | What the demo rejects |
| --- | --- | --- |
| [BIP 363 v0.2.0 · SHRINCS](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) | Generate a key pair, sign a message statelessly and verify a 5,777-byte signature | A signature checked under the wrong context |
| [BIP 360 v0.13.0 · Pay-to-Merkle-Root](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360.mediawiki) | Build a script tree and prove a script belongs to it | A Merkle proof with one byte changed |

The [`shrincs` API](docs/BITCOIN.md#shrincs-api) signs statelessly and verifies both stateless and stateful signatures. The [`p2mr` API](docs/BITCOIN.md#p2mr-api) checks script inclusion only. These helpers cannot execute Bitcoin Script, sign a transaction or migrate a wallet.

See the [Bitcoin API, draft revisions and Waystone proposal](docs/BITCOIN.md) for scope and limitations. Working with [libbitcoinpqc](https://github.com/cryptoquick/libbitcoinpqc/tree/616eb293205cd7e3c401e1710114a10dbd9d00b0/tests/vectors)? The standard API has cross-implementation tests for its ML-DSA-44 and SLH-DSA-SHA2-128s vectors.

## Choose a cryptographic provider

Use the existing byte APIs for portable Rust/WASM. When your deployment requires explicit key custody or an algorithm allowlist, use a provider client. A client stays with the selected backend. Unsupported operations fail without switching providers.

| Need | Choose |
| --- | --- |
| Node.js and browsers | `wasmProvider` from `fips-crypto/providers` |
| Node.js 26+ with OpenSSL support | `nodeProvider` from `fips-crypto/node` |
| Keys held by an HSM or KMS | Supply a [trusted adapter](docs/PROVIDERS.md#connect-an-existing-signing-service) for your service |

Run the [provider example](examples/providers.mjs) on Node.js 26+ to check WASM and native signatures and exchange an ML-KEM-768 secret. Private key handles belong to one client. Release them with `await client.destroy(privateKey)` after pending operations finish.

```bash
node ./node_modules/fips-crypto/examples/providers.mjs
```

[Pin allowed algorithms](docs/PROVIDERS.md#start-with-an-explicit-policy) · [Check the validation boundary](docs/STANDARDS-COMPLIANCE.md)

## Performance and bundle size

How much work does a request do, and what must a browser download? The answers differ by algorithm. These are warmed calls on one Apple M2 Max with Node.js 26.15.1 and OpenSSL 4.1.1. Values are median microseconds per operation. Lower is faster.

| Operation | fips-crypto 2.1.0 | @noble/post-quantum 0.8.0 | Native Node.js |
| --- | ---: | ---: | ---: |
| ML-KEM-768 encapsulate | 46.7 | 52.5 | 23.3 |
| ML-DSA-65 sign | 505.8 | 480.9 | 467.6 |
| ML-DSA-65 verify | 136.5 | 183.5 | 94.4 |
| SLH-DSA-SHA2-128f sign | 47,050.4 | 23,211.1 | 4,096.2 |

For ML-KEM-768 via `/auto`, the complete webpack production build fell from **90,415 to 78,008 bytes gzipped** since 2.0.2, including lazy JS and WASM. The [standards-only build](docs/STANDARDS-BUILD.md) used 71,787 bytes and the corresponding Noble import used 8,980 bytes. Choose according to your runtime, operations and download budget. See [all nine operations, both package profiles and reproduction commands](docs/PERFORMANCE.md).

## Sign in a worker

Move ML-DSA-65 key generation and signing off the main thread. Run the installed Node.js example from 2.1.0 or later.

```bash
node ./node_modules/fips-crypto/examples/node-worker.mjs
```

The worker generates a disposable key and sends back only a public key and signature. The main thread verifies the example message. Use a separately trusted public key in a real verifier. See [browser worker setup and deployment](docs/BROWSERS.md) for the same example in a web app.

## Validation and testing

The [2.1.0 security review](docs/SECURITY-REVIEW-210.md) covers provider lifetimes, worker inputs, package integrity and evidence verification. The [internal 2.0.0 security review](https://github.com/fzheng/fips-crypto/blob/v2.0.0/docs/SECURITY-REVIEW.md) covered the Rust core, JS/WASM boundary, draft formats and release process. [Remaining risks](https://github.com/fzheng/fips-crypto/blob/v2.0.0/docs/SECURITY-REVIEW.md#remaining-release-risks) include timing behavior and residual key material. The library has not had an independent security audit.

| Evaluation question | [Local results for 2.1.0](docs/INTEROPERABILITY.md#local-results-for-210) |
| --- | --- |
| Do other implementations agree? | Two-way checks with Node.js 26 and OpenSSL 4.1.1 across all 18 standard parameter sets, plus 162 [NIST ACVP](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) key generation cases. |
| Does the installed package work in browsers? | Each of nine browser and bundler combinations passed 383 checks for the full package and 361 for the standards-only build. These include provider and worker signing, corrupt WASM and unavailable randomness. |
| Can I compare Bitcoin results? | [Pinned test fixtures](https://github.com/fzheng/fips-crypto/blob/v2.0.0/CONTRIBUTING.md#independent-fixtures) cover the Python SHRINCS implementation, BIP 360 examples and libbitcoinpqc signatures. |

[Reproduce the tests](CONTRIBUTING.md#browser-and-release-checks) · [Read the release notes](https://github.com/fzheng/fips-crypto/releases) · [Verify your installation](#supply-chain-integrity)

## API

### Entrypoints

| Import path | Initialization and purpose |
| --- | --- |
| `fips-crypto/auto` | All standard algorithms. Loads WASM on first use. |
| `fips-crypto` | All standard algorithms. Call `await init()` once before use. |
| `fips-crypto/ml-kem` | Call `await initMlKem()` for key encapsulation. |
| `fips-crypto/ml-dsa` | Call `await initMlDsa()` for lattice-based signatures. |
| `fips-crypto/slh-dsa` | Call `await initSlhDsa()` for hash-based signatures. |
| `fips-crypto/providers` | [Create a client](docs/PROVIDERS.md) with WASM or your own adapter and a required algorithm allowlist. |
| `fips-crypto/node` | Native Node.js 26+ provider for that client. |
| `fips-crypto/bitcoin` | On-demand `shrincs` and `p2mr` for [offline experiments](docs/BITCOIN.md). |
| `fips-crypto/legacy` | On-demand `recoverV1KeyPair` for [affected 1.0.0 seeds](docs/MIGRATION.md) only. |

### Runtime support

| Runtime | Test scope |
| --- | --- |
| Node.js 22, 24, 26 | [CI matrix](https://github.com/fzheng/fips-crypto/blob/main/.github/workflows/ci.yml) for Linux, macOS and Windows. Supports ESM and [CommonJS](examples/commonjs-usage.cjs). Native OpenSSL examples require 26+. |
| Node.js 20 | Minimum compatible major, with a Linux CI check. Use a [maintained Node.js release](https://nodejs.org/en/about/previous-releases) for deployment. |
| Chromium, Firefox, WebKit | [Production builds with webpack 5, Vite 8 and esbuild](CONTRIBUTING.md#browser-and-release-checks). Requires Web Crypto in a secure context. |
| Bun and Deno | No runtime test coverage. |

Use [the browser guide](docs/BROWSERS.md) for ES module builds, worker URLs, MIME types and Content Security Policy. Every family uses the same lazy WASM asset. Deploy the matching JS and WASM files together from a trusted origin. Only the Node loader verifies the binary digest at runtime.

### Methods

Standard operations always return promises. The first `/auto` operation loads WASM and copies byte inputs before waiting. Use `await init()` with the root import to move the load to startup. There is no synchronous mode after initialization. Computation still runs on the calling thread, so use a worker for latency-sensitive applications. Read `.params` synchronously for names and sizes without loading WASM.

| Operation | Result |
| --- | --- |
| `await algorithm.keygen(seed?)` | `{ publicKey, secretKey }` |
| `await kem.encapsulate(publicKey, seed?)` | `{ ciphertext, sharedSecret }` |
| `await kem.decapsulate(secretKey, ciphertext)` | Shared secret bytes |
| `await dsa.sign(secretKey, message, context?)` | Signature bytes for ML-DSA or SLH-DSA |
| `await dsa.verify(publicKey, message, signature, context?)` | `true` or `false` for correctly sized inputs |

**Omit seeds for fresh randomness.** The optional arguments have different purposes.

- `keygen(seed)` reproduces a key for tests or [authenticated backup recovery](docs/INTEROPERABILITY.md#restoring-a-standard-key-from-a-seed). Treat a seed as a private key. Never reuse it across algorithms, parameter sets or protocols.
- `encapsulate(publicKey, seed)` takes 32 bytes for **deterministic tests only**. Always call `encapsulate(publicKey)` in a live exchange.
- Sign the original message bytes. The optional signing context defaults to empty and must match at verification, up to 255 bytes. Standard signing uses fresh randomness.

### Errors

For standard operations, handle both the resolved value and rejected promises. Import `FipsCryptoError` and `ErrorCodes` from `fips-crypto` to check `error.code` on library errors.

| Condition | Result |
| --- | --- |
| Signature check fails with correctly sized inputs, including a different context | `verify` resolves to `false` |
| ML-KEM ciphertext is altered but still the right size | `decapsulate` can resolve to a different 32-byte secret through implicit rejection |
| Byte argument has the wrong type | Rejects with `TypeError` |
| Missing or failed WASM initialization | Rejects with `WASM_NOT_INITIALIZED` |
| Wrong input length | Rejects with `INVALID_KEY_LENGTH`, `INVALID_CIPHERTEXT_LENGTH`, `INVALID_SIGNATURE_LENGTH`, `INVALID_SEED_LENGTH` or `INVALID_CONTEXT_LENGTH` |
| Noncanonical ML-KEM encapsulation key or incorrect embedded key hash | Rejects with `INVALID_KEY` |
| Random source or other runtime failure | Can reject without a library error code. Stop the operation. |

ML-DSA and SLH-DSA check key lengths and do not use `INVALID_KEY` to validate signing identities. Authenticate all imported keys separately. See [Bitcoin verification behavior](docs/BITCOIN.md) for the draft APIs.

## Algorithm parameters

Sizes below are raw bytes before encoding. The category is the NIST security category. Choose the parameter set your protocol specifies.

### ML-KEM

| Export | Category | Public key | Secret key | Ciphertext | Shared secret |
| --- | --- | --- | --- | --- | --- |
| `ml_kem512` | 1 | 800 | 1,632 | 768 | 32 |
| `ml_kem768` | 3 | 1,184 | 2,400 | 1,088 | 32 |
| `ml_kem1024` | 5 | 1,568 | 3,168 | 1,568 | 32 |

### ML-DSA

| Export | Category | Public key | Secret key | Signature |
| --- | --- | --- | --- | --- |
| `ml_dsa44` | 2 | 1,312 | 2,560 | 2,420 |
| `ml_dsa65` | 3 | 1,952 | 4,032 | 3,309 |
| `ml_dsa87` | 5 | 2,592 | 4,896 | 4,627 |

### SLH-DSA

SHA2 and SHAKE variants share sizes. The `s` suffix favors smaller signatures and `f` favors faster signing.

| SHA2 export | SHAKE export | Category | Public key | Secret key | Signature |
| --- | --- | --- | --- | --- | --- |
| `slh_dsa_sha2_128s` | `slh_dsa_shake_128s` | 1 | 32 | 64 | 7,856 |
| `slh_dsa_sha2_128f` | `slh_dsa_shake_128f` | 1 | 32 | 64 | 17,088 |
| `slh_dsa_sha2_192s` | `slh_dsa_shake_192s` | 3 | 48 | 96 | 16,224 |
| `slh_dsa_sha2_192f` | `slh_dsa_shake_192f` | 3 | 48 | 96 | 35,664 |
| `slh_dsa_sha2_256s` | `slh_dsa_shake_256s` | 5 | 64 | 128 | 29,792 |
| `slh_dsa_sha2_256f` | `slh_dsa_shake_256f` | 5 | 64 | 128 | 49,856 |

## Security

- Rust key pairs are cleared on drop. Overwriting JavaScript arrays with `.fill(0)` is best effort. Garbage collection and WASM memory can leave copies.
- The library makes no constant-time guarantee. Assess timing and memory handling on your deployment platform.
- Cryptographic work can block the JavaScript thread. Use workers for latency-sensitive paths and bound message sizes and request rates.

### Maintenance and compatibility

The standard API is the first maintenance priority. Across 2.x minor and patch releases we preserve standard parameter identifiers, raw formats and key derivation from valid seeds. Bitcoin experiments track pinned drafts separately. See [supported versions and deprecations](SECURITY.md#maintenance-and-compatibility).

Read the [security model](docs/SECURITY-MODEL.md) and [report vulnerabilities privately](SECURITY.md#reporting-a-vulnerability). The [response targets](SECURITY.md#response-timeline) are 48 hours for acknowledgment and seven days for an initial assessment.

### Supply chain integrity

Start with the [Government Security Assurance Center](docs/GOVERNMENT.md). The 2.1.0 release workflow attaches a [security evidence ZIP](docs/SECURITY-ASSURANCE.md) with a PDF summary, dependency and cryptography inventories, test results, scanner reports and digests for both packages. [Authenticate the release artifacts](docs/SUPPLY-CHAIN.md#verify-a-release) and [compare a clean rebuild](docs/REPRODUCIBLE-BUILDS.md) before installation.

For the full package installed from npm, also run these checks from your application.

```bash
npm audit signatures
node ./node_modules/fips-crypto/dist/verify-integrity.cjs
```

[Check the npm provenance](SECURITY.md#verifying-package-provenance) against the expected repository, workflow and commit. The local verifier checks the shared WASM binary and both sets of JavaScript bindings. It relies on trusted code and manifests inside the package.

## Building from source

Install [Rust, wasm-pack and Node.js 26](CONTRIBUTING.md#prerequisites) for the full development suite.

```bash
git clone https://github.com/fzheng/fips-crypto.git
cd fips-crypto
rustup target add wasm32-unknown-unknown
npm ci --ignore-scripts
npm run build
npm test
```

Run `npm run bench:compare` for timings against Noble and native Node.js or `npm run bench:bundle` for per-entry download sizes. See [contributing](CONTRIBUTING.md#common-commands) for Rust tests, vectors, browser checks, interoperability and packaging.

## More examples

- [ML-KEM key establishment](examples/key-encapsulation.mjs) and [CommonJS usage](examples/commonjs-usage.cjs)
- [Browser messaging demo](https://github.com/fzheng/fips-crypto-demo) using ML-KEM and ML-DSA
- [ML-DSA wallet simulation](examples/quantum-safe-wallet.mjs) for a fictional payment protocol

## Share your use case

[Ask an integration question](https://github.com/fzheng/fips-crypto/issues/new) with your runtime, algorithm or Bitcoin draft, and the constraint you're testing. Use disposable test data. [Report security issues privately](SECURITY.md#reporting-a-vulnerability).

[MIT license](LICENSE) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
