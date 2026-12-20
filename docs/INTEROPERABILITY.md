# Interoperability and byte formats

The 18 standard algorithms take and return raw bytes. Use the same parameter set and protocol version at both ends. Authenticate the association between a key, its algorithm and its owner separately. Length alone cannot identify a key or its encoding.

## Try both directions with Node.js

The examples ship with the full `fips-crypto` package starting in 2.0.2. Both distributions include the [provider example](../examples/providers.mjs) with private handles starting in 2.1.0. Use Node.js 26+ with the corresponding OpenSSL algorithms enabled. Each example generates disposable keys in memory and prints only the result.

```bash
node ./node_modules/fips-crypto/examples/node-ml-dsa.mjs
node ./node_modules/fips-crypto/examples/node-ml-kem.mjs
```

| Example | What crosses the boundary | Expected result |
| --- | --- | --- |
| [ML-DSA-65](../examples/node-ml-dsa.mjs) | Node signs a manifest. The library verifies it with a public key extracted from DER. Then Node verifies a library signature. | Both checks succeed. A different context returns `false`. Passing the whole DER container rejects with `INVALID_KEY_LENGTH`. |
| [ML-KEM-768](../examples/node-ml-kem.mjs) | Each implementation takes a turn encapsulating to the other's public key. The recipient decapsulates the returned ciphertext. | Each pair of 32-byte secrets matches. Private keys stay with their owners. |

The KEM demo compares secrets in a single process. Never transmit a shared secret to compare it with a peer. Use your protocol's authentication and key confirmation. A correctly sized altered ciphertext can yield a different secret without an exception.

## Standard API encodings

All byte arguments must be `Uint8Array` values, including Node.js `Buffer` instances. The package adds no algorithm identifiers, version bytes, length prefixes or text encoding. See the [size tables](API.md#algorithm-parameters) or the algorithm's `.params` for each length.

| Standard | `publicKey` | `secretKey` | Other outputs |
| --- | --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ML-KEM | Encapsulation key `ek` | Expanded decapsulation key `dk` | Ciphertext `c` and 32-byte shared secret `K` |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA | Encoded verification key `pk` | Encoded signing key `sk` | Detached signature from pure ML-DSA |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) SLH-DSA | `PK.seed` followed by `PK.root` | `SK.seed`, `SK.prf`, `PK.seed`, `PK.root` in order | Detached signature from pure SLH-DSA |

For signatures, pass the original message bytes and exactly the same context (0–255 bytes, empty by default). Neither the message nor the context is included in the returned signature. Agree on serialization before signing, including whitespace and Unicode encoding. These calls do not implement HashML-DSA or HashSLH-DSA. Passing a digest as the message would sign that digest in pure mode.

## Importing and exporting keys

The library has no built-in parser for SPKI, PKCS#8, PEM, DER, JWK or COSE. Decode the container with a trusted implementation of the relevant format. Check the declared algorithm, parameter set, key type and allowed usage before extracting the bytes.

- **SPKI public key in DER or PEM.** Use [`crypto.createPublicKey`](https://nodejs.org/api/crypto.html#cryptocreatepublickeykey) to parse the key. In the ML-DSA example, check `asymmetricKeyType === 'ml-dsa-65'` and call [`key.export({ format: 'raw-public' })`](https://nodejs.org/api/crypto.html#keyobjectexportoptions). The result is 1,952 bytes. Never strip a fixed number of header bytes.
- **Raw public key to Node.** Both examples pass `format: 'raw-public'` and the expected `asymmetricKeyType` to `createPublicKey`. This wraps the bytes as a Node `KeyObject`.
- **PKCS#8 private key.** Prefer keeping private keys in their original provider. For authorized migrations, check whether its format stores a seed, an expanded key or both. A seed is input to the matching `keygen`, never a `secretKey` argument to signing or decapsulation.
- **JWK, COSE and text transports.** Follow the specific profile's rules for binary fields, Base64 or Base64url, and protected metadata. Validate encodings before decoding. The signature API expects the raw detached signature and the exact bytes the profile signs.

## Restoring a standard key from a seed

Omit the seed for new keys. For recovery, use an authenticated backup with the original version and parameter set. A seed grants the same access as the private key. Keep it secret and verify the restored public key against a trusted record. Preserve the integrity of the **entire** backup even when the public key matches.

| Family | `keygen(seed)` input in 2.x |
| --- | --- |
| ML-KEM | 64 bytes, 32-byte `d` followed by 32-byte `z` |
| ML-DSA | 32-byte `ξ` |
| SLH-DSA | `SK.seed`, `SK.prf`, `PK.seed` in order. Each is 16, 24 or 32 bytes for levels 128, 192 or 256, respectively. |

Never reuse seed material across algorithms, parameter sets or protocols. See [NIST's seed guidance for ML-KEM and ML-DSA](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs), the [2.x compatibility policy](../SECURITY.md#maintenance-and-compatibility) and the [1.0.0 recovery exceptions](MIGRATION.md#upgrading-from-100-to-200).

ML-KEM encapsulation needs fresh randomness for each exchange. Use `encapsulate(publicKey)`. The [test helper](MIGRATION.md#deterministic-test-vectors) takes a separate 32-byte input for fixtures only.

## Reproduce the checks

From a built checkout on Node.js 26, run `npm run test:interop` for all 18 parameter sets. The suite checks key derivation, signatures with empty and maximum-length contexts, and ML-KEM ciphertexts including implicit rejection. [Package tests](../CONTRIBUTING.md#browser-and-release-checks) run the two examples from an offline installation. [Bitcoin draft formats](BITCOIN.md) have their own APIs and fixtures.

### Local results for 2.2.0

Checked on 20 December 2026 UTC on macOS arm64 with Node.js 26.15.1, OpenSSL 4.1.1, Rust 1.97.1 and wasm-pack 0.14.0.

| Scope | Results |
| --- | --- |
| Standard operations | Both archives passed two-way OpenSSL checks for all 18 parameter sets and 162 NIST ACVP key generation cases each. |
| Seed migration | A local comparison with the 2.1.0 release restored the same public and secret bytes for one disposable seed per parameter set. All three ML-KEM test cases matched the earlier overload and Noble 0.8.0. Tests cover input snapshots, malformed inputs, fresh randomness and editor deprecation hints. |
| Unit suites | 1,093 Vitest tests and 237 Rust tests with default features, 231 Rust tests without them. |
| Installed consumers | ESM, CommonJS and TypeScript checks passed for both builds on Node.js 20.20.2 and 26.15.1. The full package exercises the README and API examples, size tables and `/testing`. The standards-only build checks that the new entry point is excluded. |
| Browsers | Playwright 1.66.1 ran webpack 5.114.0, Vite 8.4.4 and esbuild 0.28.2 production builds in Chromium 161.0.8219.4, Firefox 162.0.1 and WebKit 27.2. Each of the nine combinations passed 388 checks for the full package and 361 for standards-only. |

The 6,741 browser assertions repeat the same scenarios across the matrix. Each combination covers metadata (2), operations and input checks (360 full, 339 standards), malformed WASM (6 or 4), unavailable randomness (17 or 13) and worker signing and concurrency (3). See the [seed migration guide](MIGRATION.md#upgrading-to-220) and [cold-start and warmed comparisons](PERFORMANCE.md).

### Local results for 2.1.0

Checked on 20 December 2026 UTC on macOS arm64 with Node.js 26.15.1, OpenSSL 4.1.1, Rust 1.97.1 and wasm-pack 0.14.0.

| Scope | Results |
| --- | --- |
| Standard algorithms | All 18 parameter sets passed two-way interoperability with Node.js. The [benchmark checks](PERFORMANCE.md#what-the-harness-measures) also exercised every provider pairing with Noble 0.8.0 for ML-KEM-768, ML-DSA-65 and SLH-DSA-SHA2-128f. |
| Unit suites | 1,078 Vitest tests including 162 NIST ACVP key generation cases, plus 236 Rust tests with default features and 231 without. |
| Package | Offline installs checked ESM, CommonJS, TypeScript, WASM exports, integrity and provider selection. The full build also exercised recovery, Bitcoin, the Node worker and native examples. |
| Browser builds | webpack 5.114.0, Vite 8.4.4 and esbuild 0.28.2 each emitted one byte-identical WASM asset from the installed package. |
| Engines | Playwright 1.66.1 ran each production build in Chromium 161.0.8219.4, Firefox 162.0.1 and WebKit 27.2. Each of the nine combinations passed 383 checks for the full package and 361 for the standards-only archive. |

The 6,696 browser assertions repeat the same scenarios across the matrix. Each combination covers metadata without fetching WASM (2), cryptographic operations and inputs including provider signatures (356 full, 339 standards), malformed WASM including worker failure (5 or 4), unavailable randomness (17 or 13) and worker signing and concurrency (3). The standards-only scenarios omit Bitcoin and legacy tests. The [security evidence](SECURITY-ASSURANCE.md) reports both profiles separately. See the [deployment guide](BROWSERS.md) for test conditions and limits.

### Local results for 2.0.2

On 20 December 2026 UTC, the following checks passed on macOS arm64 with Node.js 26.15.1, OpenSSL 4.1.1 and Rust 1.97.1.

| Check | Result |
| --- | --- |
| `npm run test:interop` | All 18 parameter sets agreed with OpenSSL in both directions. |
| `npm run test:coverage` | 1,022 tests passed, including 162 NIST ACVP key generation cases and one repeated case per parameter set through `/auto`. |
| `cargo test --locked` | 236 tests passed in each of the debug and release profiles. |
| `npm run test:pack` | A fresh offline install passed ESM, CommonJS, TypeScript, integrity, recovery, Bitcoin and native interoperability checks. |
| `npm run test:browser` | With webpack 5.114.0 and Playwright 1.66.1, Chromium 161.0.8219.4, Firefox 162.0.1 and WebKit 27.2 each passed 354 operation and input checks, 4 corrupt WASM checks and 17 randomness failure checks. |

These are local functional tests. They do not establish side-channel resistance, production readiness or regulatory validation. The [internal security review](SECURITY-REVIEW.md) describes the earlier 2.0.0 release.
