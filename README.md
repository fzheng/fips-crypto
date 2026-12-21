# fips-crypto

**Post-quantum cryptography for JavaScript and TypeScript.** Sign documents, verify software releases and establish shared secrets in Node.js and browsers.

[![npm version](https://img.shields.io/npm/v/fips-crypto.svg)](https://www.npmjs.com/package/fips-crypto)
[![CI](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/fips-crypto.svg)](https://github.com/fzheng/fips-crypto/blob/v2.2.1/LICENSE)

[![Try it live – PQC Messenger](https://img.shields.io/badge/Try%20it%20live-PQC%20Messenger-1d4ed8?style=for-the-badge)](https://fzheng.github.io/fips-crypto-demo/#messenger)
[![Try it live – Bitcoin Lab](https://img.shields.io/badge/Try%20it%20live-Bitcoin%20Lab-b45309?style=for-the-badge)](https://fzheng.github.io/fips-crypto-demo/#bitcoin)

Try encrypted messaging between two tabs in the same browser profile, or flip a bit in a Bitcoin Merkle proof and see why verification fails. Use sample data only.

[Quick start](#quick-start) · [Migration](#plan-a-post-quantum-migration) · [Enterprise security](#enterprise-and-government-security) · [Government guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/GOVERNMENT.md) · [Bitcoin research](#bitcoin-post-quantum-research) · [API](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md)

## What can I build?

| I want to… | Start with |
| --- | --- |
| Sign a document or verify a release manifest | [ML-DSA (FIPS 204)](#quick-start) |
| Establish a shared secret between two applications | [ML-KEM (FIPS 203)](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md#establish-a-shared-secret-with-a-provider) |
| Compare hash-based signatures | [SLH-DSA (FIPS 205)](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md#compare-hash-based-signatures) |
| Keep keys in an existing signing service | [Write a provider adapter](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/PROVIDERS.md#connect-an-existing-signing-service) |
| Explore draft Bitcoin proposals | [Try Bitcoin Lab](https://fzheng.github.io/fips-crypto-demo/#bitcoin) |

## Choose a package

Both builds ship with prebuilt WebAssembly, TypeScript declarations and **zero runtime npm dependencies**. They support all 18 standard parameter sets. [Review the Rust dependencies](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/DEPENDENCIES.md).

- Use the **full npm package** for the standard algorithms, experimental Bitcoin APIs, legacy key recovery and test helpers.
- Choose the **[standards-only archive](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/STANDARDS-BUILD.md)** to exclude Bitcoin, legacy recovery and test helpers. Importing a single algorithm from npm still uses the full binary.

## Quick start

**Create and verify your first post-quantum signature in under a minute.**

This example generates a key pair, signs a sample JSON release manifest with ML-DSA-65 and verifies the signature.

Install the full package in a project using a maintained [Node.js release](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md#runtime-support). For a browser project, follow the [browser setup guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/BROWSERS.md#browser-project).

```bash
npm install fips-crypto@2.2.1
```

Save the following code as `manifest.mjs`.

```js
import { createClient, wasmProvider } from 'fips-crypto/providers';

const client = createClient(wasmProvider, ['ML-DSA-65']);
const utf8 = new TextEncoder();
const manifest = utf8.encode('{"release":"2.2.1"}');
const context = utf8.encode('example.org/release-manifest/v1');
const { publicKey, privateKey } = await client.keygen('ML-DSA-65');

try {
  const signature = await client.sign(privateKey, manifest, context);
  const valid = await client.verify('ML-DSA-65', publicKey, manifest, signature, context);
  if (!valid) throw new Error('Invalid manifest');
  console.log(`Signature verified (${signature.byteLength} bytes)`);
} finally {
  await client.destroy(privateKey);
}
```

Run the example.

```bash
node manifest.mjs
```

**Expected output**

```text
Signature verified (3309 bytes)
```

- The list in `createClient` limits this client to **ML-DSA-65**.
- Each run creates a **fresh key pair**. The client doesn't accept a seed, so you can't accidentally reuse one.

When verifying someone else's release, get their public key from a trusted source. [Compare WebAssembly and native Node.js 26+](https://github.com/fzheng/fips-crypto/blob/v2.2.1/examples/providers.mjs).

## Plan a post-quantum migration

1. **Start with one test release.** Try ML-DSA alongside your existing signature checks.
2. Change the manifest **after signing** and confirm that verification fails. [Review error handling](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md#errors).
3. [Check your field sizes](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md#check-field-sizes). The 3,309-byte signature above grows to **4,412 bytes in Base64**. It won't fit in a 4 KiB field.
4. [Test with your existing tools](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/INTEROPERABILITY.md). Before rollout, decide who manages keys, monitors failures and can roll back the change.

For TLS, [check which upgrades your TLS stack supports](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/MIGRATION.md#hybrid-migration). If you already use fips-crypto, [review seed handling and key recovery in 2.2.x](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/MIGRATION.md#upgrading-to-220).

## Enterprise and government security

[Download the 2.2.1 security evidence ZIP](https://github.com/fzheng/fips-crypto/releases/download/v2.2.1/fips-crypto-2.2.1-security-evidence.zip) and [verify it against the release](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/SUPPLY-CHAIN.md#verify-a-release). Start with the PDF summary.

- **Enterprise teams** can review [software and cryptography inventories, test results and scan reports](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/SECURITY-ASSURANCE.md), then check [where private keys live](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/PROVIDERS.md).
- **Government teams** can use the [Government Security Assurance Center](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/GOVERNMENT.md) to document a pilot, check [standards and validation status](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/STANDARDS-COMPLIANCE.md) and review the [audit record](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/SECURITY-AUDITS.md).

After installing from npm, check package signatures and the installed WebAssembly files.

```bash
npm audit signatures
node ./node_modules/fips-crypto/dist/verify-integrity.cjs
```

The local check uses checksums shipped with the package. [Verify the package source separately](https://github.com/fzheng/fips-crypto/blob/v2.2.1/SECURITY.md#verifying-package-provenance).

## Bitcoin post-quantum research

[Open Bitcoin Lab](https://fzheng.github.io/fips-crypto-demo/#bitcoin) to try two experimental proposals.

- **SHRINCS (draft BIP 363)** — Sign a sample message, then see verification fail when the message changes.
- **Pay-to-Merkle-Root (draft BIP 360)** — Check a script's inclusion in a Merkle tree, then flip one bit in its proof.

The full package includes [both experiments](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/BITCOIN.md) under `fips-crypto/bitcoin`. Run them locally with Node.js.

```bash
node ./node_modules/fips-crypto/examples/bitcoin-proposals.mjs
```

**Use disposable keys only.** Never enter wallet keys or send bitcoin to demo outputs. These experiments cannot sign transactions or migrate a wallet.

## Startup and performance

WebAssembly adds a browser download and a startup cost. In our 2.2.0 benchmarks on an Apple M2 Max, WebAssembly had the lowest median time for ML-DSA-65 signing. Native Node.js led the other eight operations. [Compare timings and bundle sizes with Noble and native Node.js](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/PERFORMANCE.md).

## Documentation and support

[API reference](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/API.md) · [Browser builds and workers](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/BROWSERS.md) · [Migration guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/MIGRATION.md) · [Releases](https://github.com/fzheng/fips-crypto/releases) · [Maintenance policy](https://github.com/fzheng/fips-crypto/blob/v2.2.1/SECURITY.md#maintenance-and-compatibility) · [Report a vulnerability privately](https://github.com/fzheng/fips-crypto/blob/v2.2.1/SECURITY.md#reporting-a-vulnerability)
