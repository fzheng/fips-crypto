# fips-crypto

**Test a post-quantum migration in Node.js and browsers.** Sign the same release manifest with Rust/WebAssembly or native Node.js, restrict which algorithms your application can use and verify the package you deploy.

[![npm version](https://img.shields.io/npm/v/fips-crypto.svg)](https://www.npmjs.com/package/fips-crypto)
[![CI](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/fips-crypto.svg)](https://github.com/fzheng/fips-crypto/blob/v2.2.0/LICENSE)

[![Try it live – PQC Messenger](https://img.shields.io/badge/Try%20it%20live-PQC%20Messenger-1d4ed8?style=for-the-badge)](https://fzheng.github.io/fips-crypto-demo/#messenger)
[![Try it live – Bitcoin Lab](https://img.shields.io/badge/Try%20it%20live-Bitcoin%20Lab-b45309?style=for-the-badge)](https://fzheng.github.io/fips-crypto-demo/#bitcoin)

Send an encrypted message between two tabs in the same browser profile, or sign a sample message and flip a bit in a Bitcoin Merkle proof. Both demos run in your browser. Use sample data only.

[Quick start](#quick-start) · [Government Security Assurance Center](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/GOVERNMENT.md) · [Bitcoin research](#bitcoin-post-quantum-research) · [Benchmarks](#startup-and-performance) · [API reference](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/API.md)

- **One JavaScript and TypeScript client** for ML-KEM, ML-DSA and SLH-DSA. Choose a provider and keep private key handles scoped to that client.
- **Zero runtime npm dependencies.** The package ships prebuilt WASM and TypeScript declarations. Review the [Rust dependencies](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/DEPENDENCIES.md) and [release evidence](#verify-a-release) for each distribution.

> **Evaluation scope** — The standard algorithms implement [FIPS 203, 204 and 205](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/STANDARDS-COMPLIANCE.md). Neither distribution has FIPS 140 module validation or an independent security audit. Where validation is required, use this library for evaluation only.

## Quick start

Install the full package in a Node.js 20+ project. Use a maintained Node release for deployment.

```bash
npm install fips-crypto@2.2.0
```

Save this as `manifest.mjs` and run `node manifest.mjs`. The client allows only ML-DSA-65. It generates a disposable key without accepting a seed.

```js
import { createClient, wasmProvider } from 'fips-crypto/providers';

const client = createClient(wasmProvider, ['ML-DSA-65']);
const utf8 = new TextEncoder();
const manifest = utf8.encode('{"release":"2.2.0"}');
const context = utf8.encode('example.org/release-manifest/v1');
const { publicKey, privateKey } = await client.keygen('ML-DSA-65');

try {
  const signature = await client.sign(privateKey, manifest, context);
  const valid = await client.verify('ML-DSA-65', publicKey, manifest, signature, context);
  if (!valid) throw new Error('Invalid manifest');
  console.log('Verified', signature.byteLength, 'bytes'); // Verified 3309 bytes
} finally {
  await client.destroy(privateKey);
}
```

Change the context on the verification line to `utf8.encode('other')` and verification fails. In a real verifier, obtain the public key from a trusted source and agree on the exact bytes to sign.

### Choose where the key lives

| Provider | Private key location | When to use it |
| --- | --- | --- |
| `wasmProvider` from `fips-crypto/providers` | Expanded bytes in process memory | Use the same application code in browsers and Node.js. |
| `nodeProvider` from `fips-crypto/node` | A native `KeyObject` | Use Node.js 26+ with the required OpenSSL operations enabled. |
| [Your own adapter](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/PROVIDERS.md#connect-an-existing-signing-service) | An existing signing service, HSM or KMS | Supply a trusted adapter and enforce access policy in the service. No vendor SDK is bundled. |

Pass the chosen provider to `createClient`. An unsupported operation fails without switching providers. A handle limits accidental key reuse across clients. Its isolation depends on the backend. [Review the provider contract](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/PROVIDERS.md).

For a Node-only service, check [native crypto](https://nodejs.org/api/crypto.html) first. To test both providers with disposable keys on Node.js 26+, run the [cross-provider example](https://github.com/fzheng/fips-crypto/blob/v2.2.0/examples/providers.mjs).

```bash
node ./node_modules/fips-crypto/examples/providers.mjs
```

## Plan a post-quantum migration

| Pilot | Measure before rollout |
| --- | --- |
| Replace a release signature with ML-DSA-65 | A signature uses 3,309 raw bytes or 4,412 Base64 bytes. A 4 KiB field cannot hold the Base64 form. [Check your limits](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/API.md#check-field-sizes). |
| Establish a secret with ML-KEM-768 | Can each peer carry a 1,184-byte public key and 1,088-byte ciphertext? [Check both directions with OpenSSL](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/INTEROPERABILITY.md). |
| Evaluate hash-based signatures | Compare signing latency with [SLH-DSA signature sizes](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/API.md#slh-dsa) for the parameter sets your protocol permits. |

For hybrid TLS, use a TLS stack that supports the required group on both peers. This library supplies individual cryptographic operations. It has no hybrid KEM, TLS implementation or composite signature scheme. [Plan negotiation, fallback and rollback](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/MIGRATION.md#hybrid-migration).

### Establish a shared secret

Save as `exchange.mjs` and run `node exchange.mjs` to check both sides in one process. In a real exchange, authenticate the recipient's public key and send only the ciphertext back.

```js
import { timingSafeEqual } from 'node:crypto';
import { createClient, wasmProvider } from 'fips-crypto/providers';

const client = createClient(wasmProvider, ['ML-KEM-768']);
const { publicKey, privateKey } = await client.keygen('ML-KEM-768');
let sent, received;
try {
  sent = await client.encapsulate('ML-KEM-768', publicKey);
  received = await client.decapsulate(privateKey, sent.ciphertext);
  if (!timingSafeEqual(sent.sharedSecret, received)) throw new Error('Exchange failed');
  console.log('Shared secrets match');
} finally {
  sent?.sharedSecret.fill(0);
  received?.fill(0);
  await client.destroy(privateKey);
}
```

**What `INVALID_KEY` catches.** The WASM byte API rejects noncanonical ML-KEM public keys and expanded decapsulation keys whose embedded public-key hash fails to match. Stop on this error. A well-formed but unintended key can still pass. A changed ciphertext of the right length can yield a different secret through implicit rejection. Use a [reviewed protocol](https://csrc.nist.gov/pubs/sp/800/227/final) for authentication, key derivation and confirmation.

**Upgrading to 2.2.0?** Call `encapsulate(publicKey)` on the byte API for every live exchange. Reusing a seed with the same recipient key repeats the shared secret. The second argument is deprecated and scheduled for removal in 3.0.0. Move deterministic fixtures to `fips-crypto/testing` in the full package. [Key recovery and test vectors](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/MIGRATION.md#upgrading-to-220) use different inputs. Check the [1.0.0 seed exceptions](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/MIGRATION.md#upgrading-from-100-to-200) before restoring older keys.

## Verify a release

Start at the [Government Security Assurance Center](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/GOVERNMENT.md) to record a migration pilot, review the validation boundary and decide which package to evaluate.

1. Choose the **full npm package** or the [standards-only archive](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/STANDARDS-BUILD.md). The latter omits Bitcoin, legacy recovery and the test helper. Both provide all 18 standard parameter sets.
2. Find the matching [GitHub release](https://github.com/fzheng/fips-crypto/releases). [Authenticate its archives and evidence ZIP](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/SUPPLY-CHAIN.md#verify-a-release). Check the source commit, digests, software and cryptography inventories, test results and scans.
3. [Repeat the build](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/REPRODUCIBLE-BUILDS.md) and compare your results with the [interoperability and browser checks](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/INTEROPERABILITY.md#local-results-for-220). Record your own provider configuration and key custody decisions.

After installing from npm, check package signatures and the local WASM and binding checksums.

```bash
npm audit signatures
node ./node_modules/fips-crypto/dist/verify-integrity.cjs
```

The local verifier trusts the packaged manifests. [Check provenance](https://github.com/fzheng/fips-crypto/blob/v2.2.0/SECURITY.md#verifying-package-provenance) separately. Scans cannot guarantee the absence of malware or vulnerabilities.

## Startup and performance

How long until the first key pair is ready? These full-package `fips-crypto/auto` results include dynamic import and the first `keygen()`, including WASM loading. Each row covers 30 fresh Node.js processes or Chromium contexts on one Apple M2 Max.

| First operation | Node.js 26 p50 / p95 | Chromium p50 / p95 |
| --- | ---: | ---: |
| ML-DSA-65 key generation | 8.89 / 9.69 ms | 7.50 / 8.10 ms |
| ML-KEM-768 key generation | 8.37 / 9.26 ms | 7.30 / 8.10 ms |

Process launch and real network transfer are excluded. Chromium used local in-memory responses. Measure your own devices and delivery path. The [benchmark report](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/PERFORMANCE.md) breaks down startup and bundle size for both distributions and compares warmed calls in the full package.

- **Browser download.** The webpack ML-KEM-768 `/auto` build used 83,840 bytes gzipped including WASM, or 76,867 for the standards-only build. The equivalent Noble import used 8,980 bytes.
- **CPU budget.** Warm SLH-DSA-SHA2-128f signing took 44.75 ms in WASM, 23.37 ms with Noble and 4.10 ms in native Node.js. For latency-sensitive applications, [move work off the main thread](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/BROWSERS.md#run-a-signing-worker).

## Bitcoin post-quantum research

The full package includes `fips-crypto/bitcoin` for **offline experiments**. Test a SHRINCS signature from draft BIP 363 and a Pay-to-Merkle-Root (P2MR) script inclusion proof from draft BIP 360.

```bash
node ./node_modules/fips-crypto/examples/bitcoin-proposals.mjs
```

Try [Bitcoin Lab in your browser](https://fzheng.github.io/fips-crypto-demo/#bitcoin) or run the [Node.js example](https://github.com/fzheng/fips-crypto/blob/v2.2.0/examples/bitcoin-proposals.mjs) to see why a mismatched signing context and an altered proof fail verification. [Read the pinned drafts, API and limitations](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/BITCOIN.md).

> **Use disposable keys only. Never use wallet keys or send bitcoin to these outputs.** These helpers cannot sign transactions or migrate a wallet.

## Maintenance and security

Standard formats and valid key derivations stay compatible across 2.x. Security fixes ship as needed. The [maintenance policy](https://github.com/fzheng/fips-crypto/blob/v2.2.0/SECURITY.md#maintenance-and-compatibility) describes review cadence and deprecations. JavaScript and WASM offer no guarantee of constant-time execution or complete memory erasure. [Review the security model](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/SECURITY-MODEL.md) and [report vulnerabilities privately](https://github.com/fzheng/fips-crypto/blob/v2.2.0/SECURITY.md#reporting-a-vulnerability).

[API and error codes](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/API.md) · [Browser builds](https://github.com/fzheng/fips-crypto/blob/v2.2.0/docs/BROWSERS.md) · [Build and test](https://github.com/fzheng/fips-crypto/blob/v2.2.0/CONTRIBUTING.md) · [Changelog](https://github.com/fzheng/fips-crypto/blob/v2.2.0/CHANGELOG.md) · [MIT license](https://github.com/fzheng/fips-crypto/blob/v2.2.0/LICENSE)
