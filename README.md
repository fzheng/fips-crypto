# fips-crypto

**Post-quantum cryptography (PQC) for JavaScript and TypeScript.** Sign a release manifest, establish a shared secret and check whether the new keys and signatures fit your application. Use the same API in Node.js and browser builds.

[![npm version](https://img.shields.io/npm/v/fips-crypto.svg)](https://www.npmjs.com/package/fips-crypto)
[![CI](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/fips-crypto.svg)](https://github.com/fzheng/fips-crypto/blob/main/LICENSE)

[Quick start](#quick-start) · [Plan a migration](#plan-a-post-quantum-migration) · [Bitcoin experiments](#bitcoin-post-quantum-research) · [Test results](#validation-and-testing) · [API](#api)

- **Migrating an application?** [Check signature sizes](#will-the-signature-fit-in-a-4-kib-field) or [try ML-KEM key establishment](#establish-a-shared-secret). We [tested all 18 ML-KEM, ML-DSA and SLH-DSA parameter sets against OpenSSL](#validation-and-testing).
- **Building Bitcoin tooling?** [Run the offline demo](#bitcoin-post-quantum-research) to verify SHRINCS signatures and P2MR proofs with `fips-crypto/bitcoin`.

> **FIPS scope** — The standard API implements [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) algorithms. This package has no [FIPS 140-2 or 140-3 module validation](https://csrc.nist.gov/projects/cryptographic-module-validation-program). Where validation is required, use it for evaluation only.

## Quick start

Run the ML-DSA-65 demo in a new **Node.js 20+** project. The package includes prebuilt WebAssembly compiled from Rust, TypeScript declarations and **zero runtime npm dependencies**.

```bash
npm install fips-crypto@2
node ./node_modules/fips-crypto/examples/digital-signatures.mjs
```

The [demo](https://github.com/fzheng/fips-crypto/blob/main/examples/digital-signatures.mjs) generates a fresh key pair. Verification passes for the original message and fails for a changed message or the wrong signing context.

**Upgrading from 1.0.0?** Read the [seed recovery and buffer reuse guide](docs/MIGRATION.md) before upgrading. Version 2 changes how all ML-KEM sets and ML-DSA-44/87 derive keys from seeds. Existing valid expanded keys remain usable.

### Sign a release manifest

Save this as `manifest.mjs` and run `node manifest.mjs`. The context ties the signature to this use of the key. A verifier needs the same context, the exact bytes and a trusted public key.

```js
import { ml_dsa65 } from 'fips-crypto/auto';

const utf8 = new TextEncoder();
const manifest = utf8.encode('{"release":"2.0.1"}');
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
| Establishes session keys with ECDH or X25519 | [ML-KEM-768](#establish-a-shared-secret) | Can the handshake carry a 1,184-byte public key and a 1,088-byte ciphertext? |
| Signs artifacts or messages with RSA or ECDSA | [ML-DSA-65](#sign-a-release-manifest) | Can every verifier read the encoded signature and reproduce the signed bytes? |
| Needs a stateless hash-based signature option | [SLH-DSA](#compare-hash-based-signatures) | How much signing time can you trade for smaller signatures? |

These examples show individual cryptographic operations. Choose parameters and message formats defined by your protocol. For TLS, certificates or a managed signing service, first check which post-quantum algorithms your provider supports.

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

## Bitcoin post-quantum research

Test a hash-based signature and a Pay-to-Merkle-Root (P2MR) script commitment in Node.js 20+. The `fips-crypto/bitcoin` module targets specific draft revisions for offline research.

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

## Validation and testing

The [internal 2.0.0 security review](https://github.com/fzheng/fips-crypto/blob/v2.0.0/docs/SECURITY-REVIEW.md) records the test environment, results, fixes and remaining risks. The library has not had an independent security audit.

| Evaluation question | Evidence for 2.0.0 |
| --- | --- |
| Do other implementations agree? | Two-way checks with Node.js 26 and OpenSSL 4.1.1 across all 18 standard parameter sets, plus 162 [NIST ACVP](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) key generation cases. |
| Does the installed package work in browsers? | webpack 5 and Playwright ran [375 checks per engine](docs/SECURITY-REVIEW.md#browser-runs) in Chromium, Firefox and WebKit, including failure cases for randomness and WASM loading. |
| Can I compare Bitcoin results? | [Pinned test fixtures](CONTRIBUTING.md#independent-fixtures) cover the Python SHRINCS implementation, BIP 360 examples and libbitcoinpqc signatures. |

[Reproduce the tests](CONTRIBUTING.md#browser-and-release-checks) · [Read the release notes](https://github.com/fzheng/fips-crypto/releases/tag/v2.0.1) · [Verify your installation](#supply-chain-integrity)

## API

### Entrypoints

| Import path | Initialization and purpose |
| --- | --- |
| `fips-crypto/auto` | All standard algorithms. Loads WASM on first use. |
| `fips-crypto` | All standard algorithms. Call `await init()` once before use. |
| `fips-crypto/ml-kem` | Call `await initMlKem()` for key encapsulation. |
| `fips-crypto/ml-dsa` | Call `await initMlDsa()` for lattice-based signatures. |
| `fips-crypto/slh-dsa` | Call `await initSlhDsa()` for hash-based signatures. |
| `fips-crypto/bitcoin` | On-demand `shrincs` and `p2mr` for [offline experiments](docs/BITCOIN.md). |
| `fips-crypto/legacy` | On-demand `recoverV1KeyPair` for [affected 1.0.0 seeds](docs/MIGRATION.md) only. |

### Runtime support

- **Node.js 20+** supports ESM and [CommonJS](examples/commonjs-usage.cjs). CI covers Linux, macOS and Windows.
- **Browsers** need Web Crypto in a secure context. Our [tested webpack 5 setup](CONTRIBUTING.md#browser-and-release-checks) enables `experiments: { asyncWebAssembly: true }`. Serve the JS chunks and WASM from a trusted origin with `application/wasm` for the binary. Check your content security policy. Only the Node loader verifies an embedded WASM digest.
- **Bun and Deno** remain untested.

### Methods

Operations are asynchronous. Binary inputs and outputs are `Uint8Array` values. The standard `/auto` API snapshots byte inputs before initialization. Read `.params` on any standard algorithm for its name and byte lengths.

| Operation | Result |
| --- | --- |
| `await algorithm.keygen(seed?)` | `{ publicKey, secretKey }` |
| `await kem.encapsulate(publicKey, seed?)` | `{ ciphertext, sharedSecret }` |
| `await kem.decapsulate(secretKey, ciphertext)` | Shared secret bytes |
| `await dsa.sign(secretKey, message, context?)` | Signature bytes for ML-DSA or SLH-DSA |
| `await dsa.verify(publicKey, message, signature, context?)` | `true` or `false` for correctly sized inputs |

Omit seeds for fresh randomness. Reserve fixed seeds for tests and recovery. Never reuse a seed across algorithms, parameter sets or protocols. Key generation accepts 64 bytes for ML-KEM, 32 for ML-DSA and 48, 72 or 96 for SLH-DSA at levels 128, 192 or 256 respectively. ML-KEM encapsulation takes an optional 32-byte seed. Signing contexts default to empty and may contain up to 255 bytes.

### Errors

Incorrect input types raise `TypeError`. For the standard API errors below, import `FipsCryptoError` and `ErrorCodes` from `fips-crypto` and check `error.code`.

- `WASM_NOT_INITIALIZED` indicates missing or failed initialization.
- `INVALID_KEY_LENGTH`, `INVALID_CIPHERTEXT_LENGTH`, `INVALID_SIGNATURE_LENGTH`, `INVALID_SEED_LENGTH` and `INVALID_CONTEXT_LENGTH` identify size errors.
- `INVALID_KEY` indicates a noncanonical ML-KEM encapsulation key or an incorrect embedded public-key hash.

See [Bitcoin verification behavior](docs/BITCOIN.md) for the draft APIs.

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

Read the [security model](docs/SECURITY-MODEL.md) and [report vulnerabilities privately](SECURITY.md#reporting-a-vulnerability).

### Supply chain integrity

```bash
npm audit signatures
node ./node_modules/fips-crypto/dist/verify-integrity.cjs
```

[Check the npm provenance](SECURITY.md#verifying-package-provenance) against the expected repository, workflow and commit. The local verifier checks both WASM binaries and their JavaScript bindings. It relies on trusted code and manifests inside the package.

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

Run `npm run bench -- --run` on your target hardware for timings. See [contributing](CONTRIBUTING.md#common-commands) for Rust tests, vectors, browser checks, interoperability and packaging.

## More examples

- [ML-KEM key establishment](examples/key-encapsulation.mjs) and [CommonJS usage](examples/commonjs-usage.cjs)
- [Browser messaging demo](https://github.com/fzheng/fips-crypto-demo) using ML-KEM and ML-DSA
- [ML-DSA wallet simulation](examples/quantum-safe-wallet.mjs) for a fictional payment protocol

## Share your use case

[Ask an integration question](https://github.com/fzheng/fips-crypto/issues/new) with your runtime, algorithm or Bitcoin draft, and the constraint you're testing. Use disposable test data. [Report security issues privately](SECURITY.md#reporting-a-vulnerability).

[MIT license](LICENSE) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
