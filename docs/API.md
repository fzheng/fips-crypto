# API and algorithm sizes

Start with the [provider client](PROVIDERS.md) for an algorithm allowlist, private key handles and fresh randomness. Use the byte API when you manage raw keys or need a specific encoding. The [interoperability guide](INTEROPERABILITY.md) covers key containers and two-way OpenSSL examples.

## Entry points

| Import path | Initialization and purpose |
| --- | --- |
| `fips-crypto/auto` | All standard algorithms. Loads WASM on first use. |
| `fips-crypto` | All standard algorithms. Call `await init()` once before use. |
| `fips-crypto/ml-kem` | Call `await initMlKem()` for key encapsulation. |
| `fips-crypto/ml-dsa` | Call `await initMlDsa()` for lattice-based signatures. |
| `fips-crypto/slh-dsa` | Call `await initSlhDsa()` for hash-based signatures. |
| `fips-crypto/providers` | [Create a client](PROVIDERS.md) with WASM or your own adapter and a required algorithm allowlist. |
| `fips-crypto/node` | Native Node.js 26+ provider for that client. |
| `fips-crypto/testing` | Full package only. [Deterministic ML-KEM test vectors](MIGRATION.md#deterministic-test-vectors) with a required 32-byte input. |
| `fips-crypto/bitcoin` | Full package only. On-demand `shrincs` and `p2mr` for [offline experiments](BITCOIN.md). |
| `fips-crypto/legacy` | Full package only. On-demand `recoverV1KeyPair` for [affected 1.0.0 seeds](MIGRATION.md) only. |

## Runtime support

| Runtime | Test scope |
| --- | --- |
| Node.js 22, 24, 26 | [CI matrix](https://github.com/fzheng/fips-crypto/blob/v2.2.1/.github/workflows/ci.yml) for Linux, macOS and Windows. Supports ESM and [CommonJS](../examples/commonjs-usage.cjs). Native OpenSSL examples require 26+. |
| Node.js 20 | Minimum compatible major, with a Linux CI check. Use a [maintained Node.js release](https://nodejs.org/en/about/previous-releases) for deployment. |
| Chromium, Firefox, WebKit | [Production builds with webpack 5, Vite 8 and esbuild](../CONTRIBUTING.md#browser-and-release-checks). Requires Web Crypto in a secure context. |
| Bun and Deno | No runtime test coverage. |

Use [the browser guide](BROWSERS.md) for ES module builds, worker URLs, MIME types and Content Security Policy. Every family uses the same lazy WASM asset. Deploy the matching JS and WASM files together from a trusted origin. Only the Node loader verifies the binary digest at runtime.

## Byte API

Standard operations always return promises. The first `/auto` operation loads WASM and copies byte inputs before waiting. Use `await init()` with the root import to move the load to startup. There is no synchronous mode after initialization. Computation still runs on the calling thread, so use a worker for latency-sensitive applications. Read `.params` synchronously for names and sizes without loading WASM.

| Operation | Result |
| --- | --- |
| `await algorithm.keygen()` | `{ publicKey, secretKey }` |
| `await kem.encapsulate(publicKey)` | `{ ciphertext, sharedSecret }` |
| `await kem.decapsulate(secretKey, ciphertext)` | Shared secret bytes |
| `await dsa.sign(secretKey, message, context?)` | Signature bytes for ML-DSA or SLH-DSA |
| `await dsa.verify(publicKey, message, signature, context?)` | `true` or `false` for correctly sized inputs |

**Use fresh randomness for each new key and exchange.** Separate recovery and test code from application code.

- `keygen(seed)` reproduces a key for tests or [authenticated backup recovery](INTEROPERABILITY.md#restoring-a-standard-key-from-a-seed). Treat a seed as a private key. Never reuse it across algorithms, parameter sets or protocols.
- Use [the dedicated test helper](MIGRATION.md#deterministic-test-vectors) for ML-KEM test vectors in the full package. The two-argument byte API is deprecated in 2.2.0 and scheduled for removal in 3.0.0. The one-argument form uses fresh randomness.
- Sign the original message bytes. The optional signing context defaults to empty and must match at verification, up to 255 bytes. Standard signing uses fresh randomness.

## Errors

For the standard WASM byte API, handle both the resolved value and rejected promises. Import `FipsCryptoError` and `ErrorCodes` from `fips-crypto` to check `error.code` on library errors.

| Condition | Result |
| --- | --- |
| Signature check fails with correctly sized inputs, including a different context | `verify` resolves to `false` |
| ML-KEM ciphertext is altered but still the right size | `decapsulate` can resolve to a different 32-byte secret through implicit rejection |
| Byte argument has the wrong type | Rejects with `TypeError` |
| Missing or failed WASM initialization | Rejects with `WASM_NOT_INITIALIZED` |
| Wrong input length | Rejects with `INVALID_KEY_LENGTH`, `INVALID_CIPHERTEXT_LENGTH`, `INVALID_SIGNATURE_LENGTH`, `INVALID_SEED_LENGTH` or `INVALID_CONTEXT_LENGTH` |
| Noncanonical ML-KEM encapsulation key or incorrect embedded key hash | Rejects with `INVALID_KEY` |
| Random source or other runtime failure | Can reject without a library error code. Stop the operation. |

ML-DSA and SLH-DSA check key lengths and do not use `INVALID_KEY` to validate signing identities. Authenticate all imported keys separately. See [Bitcoin verification behavior](BITCOIN.md) for the draft APIs.

The [FIPS 203 input checks](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf#page=46) catch some malformed keys, including an expanded decapsulation key whose stored hash disagrees with the embedded public key. They cannot identify every damaged key, establish ownership or confirm a shared secret. A different well-formed key can pass. See [protocol migration](MIGRATION.md#hybrid-migration) for the surrounding controls.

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

## Check field sizes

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

## Establish a shared secret with a provider

This example uses the same [provider client](PROVIDERS.md) as the README. Save it as `exchange.mjs` and run `node exchange.mjs` to simulate both parties in one process. It prints `Shared secrets match` on success.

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

In an application, authenticate the recipient's public key and send only the ciphertext back. Use a reviewed protocol for key derivation and confirmation. See [error handling](#errors) and the [cross-provider example](../examples/providers.mjs).

## Byte API examples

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
  if (!timingSafeEqual(sender.sharedSecret, recovered)) throw new Error('Exchange failed');
  console.log('Shared secrets match');
} finally {
  secretKey.fill(0);
  sender?.sharedSecret.fill(0);
  recovered?.fill(0);
}
```

ML-KEM establishes a 32-byte secret. Use a reviewed protocol for peer authentication, key derivation and authenticated encryption of your data. An altered ciphertext of the expected length can still produce a secret through implicit rejection. Successful decapsulation alone cannot authenticate the exchange. See [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).

### Sign and verify

Save this as `manifest.mjs` and run `node manifest.mjs`. The context ties the signature to this use of the key. A verifier needs the same context, the exact bytes and a trusted public key.

```js
import { ml_dsa65 } from 'fips-crypto/auto';

const utf8 = new TextEncoder();
const manifest = utf8.encode('{"release":"2.2.1"}');
const context = utf8.encode('example.org/release-manifest/v1');
const { publicKey, secretKey } = await ml_dsa65.keygen();

try {
  const signature = await ml_dsa65.sign(secretKey, manifest, context);
  const valid = await ml_dsa65.verify(publicKey, manifest, signature, context);
  if (!valid) throw new Error('Invalid manifest');
  console.log(signature.byteLength); // 3309
} finally {
  secretKey.fill(0);
}
```

### Compare hash-based signatures

The [SLH-DSA example](../examples/hash-based-signatures.mjs) times signing and verification and prints signature sizes. The same `keygen`, `sign` and `verify` calls work for both ML-DSA and SLH-DSA.

```bash
node ./node_modules/fips-crypto/examples/hash-based-signatures.mjs
```

To compare two variants at the same security level, replace `ml_dsa65` throughout `manifest.mjs` with `slh_dsa_sha2_192s`, then `slh_dsa_sha2_192f`. Expect a 16,224-byte signature from the smaller variant and 35,664 bytes from the faster-signing variant.

The full package includes installed examples for [digital signatures](../examples/digital-signatures.mjs), [key encapsulation](../examples/key-encapsulation.mjs), [CommonJS](../examples/commonjs-usage.cjs) and a [fictional payment protocol](../examples/quantum-safe-wallet.mjs). Use disposable keys.
