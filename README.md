# fips-crypto

Post-quantum cryptography for JavaScript and TypeScript with a Rust and WebAssembly core. The standard API covers ML-KEM, ML-DSA and SLH-DSA. The optional `fips-crypto/bitcoin` module supports offline experiments with SHRINCS and P2MR.

[![CI](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/fzheng/fips-crypto/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/fips-crypto.svg)](https://www.npmjs.com/package/fips-crypto)
[![npm downloads](https://img.shields.io/npm/dw/fips-crypto.svg)](https://www.npmjs.com/package/fips-crypto)
[![codecov](https://codecov.io/gh/fzheng/fips-crypto/graph/badge.svg?token=X6HH8RWTDZ)](https://codecov.io/gh/fzheng/fips-crypto)
[![license](https://img.shields.io/npm/l/fips-crypto.svg?color=blue)](https://github.com/fzheng/fips-crypto/blob/main/LICENSE)
[![FIPS 203](https://img.shields.io/badge/FIPS%20203-ML--KEM-blue)](https://csrc.nist.gov/pubs/fips/203/final)
[![FIPS 204](https://img.shields.io/badge/FIPS%20204-ML--DSA-blue)](https://csrc.nist.gov/pubs/fips/204/final)
[![FIPS 205](https://img.shields.io/badge/FIPS%20205-SLH--DSA-blue)](https://csrc.nist.gov/pubs/fips/205/final)
[![provenance](https://img.shields.io/badge/provenance-sigstore-green)](https://www.npmjs.com/package/fips-crypto)

**Upgrading from 1.0.0?** Version 2 corrects deterministic key generation for all ML-KEM sets and ML-DSA-44/87. Existing expanded keys remain usable. If you store only seeds, read the [migration guide](docs/MIGRATION.md) before upgrading. Use `fips-crypto/legacy` only for recovery.

> **Compliance** — This package implements algorithms from FIPS 203, 204 and 205. It has no FIPS 140-2 or 140-3 module validation. The experimental Bitcoin and legacy recovery APIs fall outside the FIPS algorithms.

## Bitcoin post-quantum research

**Offline testing only. Never fund draft outputs or use real wallet keys.** As of December 17, 2026, [Waystone](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789) proposes a Bitcoin cryptography upgrade. Its hash-based option is [draft BIP 363 (SHRINCS)](https://github.com/bitcoin/bips/pull/2407). [Draft BIP 360 (P2MR)](https://bips.dev/360/) defines script commitments. Neither is an activated Bitcoin rule. This library provides primitives for testing and does not construct or sign Bitcoin transactions.

```ts
import { shrincs } from 'fips-crypto/bitcoin';

const message = new TextEncoder().encode('offline experiment');
const { publicKey, secretKey } = await shrincs.keygen();
try {
  const signature = await shrincs.sign(secretKey, message);
  console.log(await shrincs.verify(publicKey, message, signature)); // true
} finally {
  secretKey.fill(0);
}
```

SHRINCS v0.2.0 uses 48-byte public keys and 82-byte secret keys. Signing uses the 5,777-byte stateless path. Verification accepts both paths, including compact stateful signatures. Safe stateful signing requires rollback-resistant storage. The separate `p2mr` helpers implement BIP 360 v0.13.0 script commitments and inclusion checks. See [research, draft revisions and API details](docs/BITCOIN.md) and the [runnable example](examples/bitcoin-proposals.mjs).

## Why post-quantum cryptography matters

A sufficiently capable quantum computer running Shor's algorithm could compromise RSA and elliptic-curve systems, including the ECDSA and Schnorr signatures used in Bitcoin. [NIST's December 2026 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) reaffirmed confidence in its post-quantum standards and called for faster migration of high-risk systems.

## Why fips-crypto

- **Standards-focused** &mdash; implements NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA)
- **Rust + WebAssembly core** &mdash; Rust key-pair structs zeroize on drop, subject to [memory and timing limitations](docs/SECURITY-MODEL.md)
- **TypeScript-first** &mdash; full type definitions, explicit input validation, clear error codes
- **Tested and benchmarked** &mdash; NIST ACVP key generation, libbitcoinpqc signatures, Python SHRINCS fixtures and BIP 360 commitments
- **Flexible** &mdash; ESM, CommonJS, auto-init; Node.js and browser builds tested using installed npm archives

## Try the standard API

For unreleased v2 features, [build this checkout](#building-from-source). The published 1.0.0 package lacks the Bitcoin and recovery entry points.

```ts
import { ml_kem768, ml_dsa65, slh_dsa_shake_192f } from 'fips-crypto/auto';

// Key encapsulation (ML-KEM)
const { publicKey, secretKey } = await ml_kem768.keygen();
const { ciphertext, sharedSecret } = await ml_kem768.encapsulate(publicKey);
const recovered = await ml_kem768.decapsulate(secretKey, ciphertext);

// Digital signatures (ML-DSA)
const message = new TextEncoder().encode('hello post-quantum world');
const keys = await ml_dsa65.keygen();
const signature = await ml_dsa65.sign(keys.secretKey, message);
const valid = await ml_dsa65.verify(keys.publicKey, message, signature);

// Hash-based signatures (SLH-DSA)
const slhKeys = await slh_dsa_shake_192f.keygen();
const slhSig = await slh_dsa_shake_192f.sign(slhKeys.secretKey, message);
const slhValid = await slh_dsa_shake_192f.verify(slhKeys.publicKey, message, slhSig);
```

See the [fips-crypto-demo](https://github.com/fzheng/fips-crypto-demo) for an interactive app, or browse the [examples/](examples/) folder for ready-to-run scripts:

- [Key Encapsulation](examples/key-encapsulation.mjs) — ML-KEM key exchange
- [Digital Signatures](examples/digital-signatures.mjs) — ML-DSA signing with context binding
- [Hash-Based Signatures](examples/hash-based-signatures.mjs) — SLH-DSA signing
- [Bitcoin proposals](examples/bitcoin-proposals.mjs) — offline SHRINCS signatures and P2MR proofs
- [Wallet simulation](examples/quantum-safe-wallet.mjs) — ML-DSA in a fictional payment protocol
- [CommonJS Usage](examples/commonjs-usage.cjs) — `require()` with auto-init

## Performance

The tables below are historical 1.x measurements on Node.js with Vitest bench. Re-run `npm run bench -- --run` on your target system for version 2, including the new key checks and Bitcoin benchmarks. Results are operations per second.

### ML-KEM (FIPS 203)

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|-----------|-----------|-----------|------------|
| keygen | 32,367 ops/s | 20,233 ops/s | 13,159 ops/s |
| encapsulate | 28,805 ops/s | 19,790 ops/s | 13,832 ops/s |
| decapsulate | 26,196 ops/s | 17,191 ops/s | 12,370 ops/s |

### ML-DSA (FIPS 204)

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|-----------|----------|----------|----------|
| keygen | 10,718 ops/s | 7,428 ops/s | 4,315 ops/s |
| sign | 3,625 ops/s | 2,073 ops/s | 1,754 ops/s |
| verify | 14,052 ops/s | 8,355 ops/s | 5,165 ops/s |

### SLH-DSA (FIPS 205) &mdash; fast variants

| Operation | SHA2-128f | SHAKE-128f | SHA2-192f | SHAKE-192f |
|-----------|----------|-----------|----------|-----------|
| keygen | 694 ops/s | 450 ops/s | 463 ops/s | 305 ops/s |
| sign | 29 ops/s | 18 ops/s | 18 ops/s | 11 ops/s |
| verify | 478 ops/s | 312 ops/s | 316 ops/s | 218 ops/s |

<details>
<summary>Reproduce these benchmarks</summary>

```bash
git clone https://github.com/fzheng/fips-crypto.git
cd fips-crypto
npm install && npm run build
npm run bench
```

Results vary by hardware and Node.js version.
</details>

## Supported algorithms

### ML-KEM (FIPS 203)

- `ml_kem512`
- `ml_kem768` &mdash; recommended
- `ml_kem1024`

### ML-DSA (FIPS 204)

- `ml_dsa44`
- `ml_dsa65` &mdash; recommended
- `ml_dsa87`

### SLH-DSA (FIPS 205)

All 12 parameter sets:

- SHA2: `slh_dsa_sha2_128s`, `slh_dsa_sha2_128f`, `slh_dsa_sha2_192s`, `slh_dsa_sha2_192f`, `slh_dsa_sha2_256s`, `slh_dsa_sha2_256f`
- SHAKE: `slh_dsa_shake_128s`, `slh_dsa_shake_128f`, `slh_dsa_shake_192s`, `slh_dsa_shake_192f`, `slh_dsa_shake_256s`, `slh_dsa_shake_256f`

`f` variants sign faster with larger signatures. `s` variants produce smaller signatures but sign more slowly.

## Choosing parameter sets

| Use case | Recommended |
|----------|-------------|
| Key encapsulation (general) | `ml_kem768` |
| Digital signatures (lattice-based) | `ml_dsa65` |
| Hash-based signatures (balanced) | `slh_dsa_sha2_192f` or `slh_dsa_shake_192f` |
| Smallest hash-based signatures | `slh_dsa_sha2_128s` or `slh_dsa_shake_128s` |

## Installation

`npm install fips-crypto` installs the published release. For a local v2 build, run `npm pack` after building, then install the resulting tarball in your test project.

```bash
npm install /path/to/fips-crypto-2.0.0.tgz
```

### Entrypoints

| Import path | Use case |
|-------------|----------|
| `fips-crypto/auto` | Lazy initialization on first use (recommended) |
| `fips-crypto` | Explicit `init()` for precise control |
| `fips-crypto/ml-kem` | ML-KEM-only import surface |
| `fips-crypto/ml-dsa` | ML-DSA-only import surface |
| `fips-crypto/slh-dsa` | SLH-DSA-only import surface |
| `fips-crypto/bitcoin` | Experimental `shrincs` and `p2mr` with on-demand loading |
| `fips-crypto/legacy` | `recoverV1KeyPair` for affected 1.0.0 seeds only |

### Runtime support

| Runtime | Status | Notes |
|---------|--------|-------|
| Node.js 20+ | Supported | CI tested on Linux, macOS, and Windows |
| Browsers | Tested via webpack 5 | Headless Chromium, Firefox and WebKit on macOS. See the [review and limitations](docs/SECURITY-REVIEW.md). |
| Bun | Untested | Community validation welcome |
| Deno | Untested | Community validation welcome |

For browsers, use a secure context with Web Crypto. The tested webpack 5 configuration enables `experiments: { asyncWebAssembly: true }`. Serve the generated chunks and the `.wasm` asset from your trusted origin with the WASM MIME type `application/wasm`. The [browser tests](CONTRIBUTING.md#browser-and-release-checks) use a restrictive content security policy. Protect the deployed assets as part of your application. Only the Node loader checks a built-in WASM digest.

## API

### Initialization

`fips-crypto/auto` initializes lazily on first use (recommended). Use `import { init } from 'fips-crypto'` and call `await init()` if you need explicit control over when WASM loads.

Use `Uint8Array` inputs. Version 2 snapshots byte arguments before auto-initialization. On 1.0.0, keep inputs unchanged until the promise settles and [review existing usage](docs/MIGRATION.md#mutable-inputs-in-100). Omit seeds for fresh randomness and reserve fixed seeds for tests or recovery. Never reuse seeds between parameter sets or protocols.

### ML-KEM

```ts
keygen(seed?: Uint8Array)           // seed: exactly 64 bytes
encapsulate(publicKey, seed?)       // seed: exactly 32 bytes
decapsulate(secretKey, ciphertext)
params                              // { name, publicKeyBytes, ... }
```

### ML-DSA

```ts
keygen(seed?: Uint8Array)                          // seed: exactly 32 bytes
sign(secretKey, message, context?: Uint8Array)     // context: max 255 bytes
verify(publicKey, message, signature, context?)
params
```

### SLH-DSA

```ts
keygen(seed?: Uint8Array)                          // seed: 48/72/96 bytes by security level
sign(secretKey, message, context?: Uint8Array)     // context: max 255 bytes
verify(publicKey, message, signature, context?)
params
```

### Errors

Standard API length and initialization errors use `FipsCryptoError` with codes `WASM_NOT_INITIALIZED`, `INVALID_KEY_LENGTH`, `INVALID_CIPHERTEXT_LENGTH`, `INVALID_SIGNATURE_LENGTH`, `INVALID_SEED_LENGTH` and `INVALID_CONTEXT_LENGTH`. ML-KEM also raises `INVALID_KEY` for a noncanonical encapsulation key or incorrect embedded public-key hash. Wrong byte-array types raise `TypeError`. The [draft APIs](docs/BITCOIN.md) describe their own verification and error behavior.

## Algorithm parameters

### ML-KEM

| Parameter set | Security | Public key | Secret key | Ciphertext | Shared secret |
|---------------|----------|------------|------------|------------|---------------|
| ML-KEM-512 | Cat 1 | 800 B | 1632 B | 768 B | 32 B |
| ML-KEM-768 | Cat 3 | 1184 B | 2400 B | 1088 B | 32 B |
| ML-KEM-1024 | Cat 5 | 1568 B | 3168 B | 1568 B | 32 B |

### ML-DSA

| Parameter set | Security | Public key | Secret key | Signature |
|---------------|----------|------------|------------|-----------|
| ML-DSA-44 | Cat 2 | 1312 B | 2560 B | 2420 B |
| ML-DSA-65 | Cat 3 | 1952 B | 4032 B | 3309 B |
| ML-DSA-87 | Cat 5 | 2592 B | 4896 B | 4627 B |

### SLH-DSA

| Parameter set | Security | Public key | Secret key | Signature |
|---------------|----------|------------|------------|-----------|
| SLH-DSA-SHA2-128s | Cat 1 | 32 B | 64 B | 7,856 B |
| SLH-DSA-SHA2-128f | Cat 1 | 32 B | 64 B | 17,088 B |
| SLH-DSA-SHA2-192s | Cat 3 | 48 B | 96 B | 16,224 B |
| SLH-DSA-SHA2-192f | Cat 3 | 48 B | 96 B | 35,664 B |
| SLH-DSA-SHA2-256s | Cat 5 | 64 B | 128 B | 29,792 B |
| SLH-DSA-SHA2-256f | Cat 5 | 64 B | 128 B | 49,856 B |
| SLH-DSA-SHAKE-128s | Cat 1 | 32 B | 64 B | 7,856 B |
| SLH-DSA-SHAKE-128f | Cat 1 | 32 B | 64 B | 17,088 B |
| SLH-DSA-SHAKE-192s | Cat 3 | 48 B | 96 B | 16,224 B |
| SLH-DSA-SHAKE-192f | Cat 3 | 48 B | 96 B | 35,664 B |
| SLH-DSA-SHAKE-256s | Cat 5 | 64 B | 128 B | 29,792 B |
| SLH-DSA-SHAKE-256f | Cat 5 | 64 B | 128 B | 49,856 B |

## Security

- The Rust core uses fixed-structure arithmetic where practical. Timing still depends on the runtime and operation.
- ML-KEM implements implicit rejection during decapsulation
- Rust key pairs zeroize on drop. Some intermediate buffers are explicitly cleared.
- JS `Uint8Array` copies are subject to garbage collection &mdash; not reliably zeroized
- WASM does not provide the same side-channel guarantees as a hardened native library

For the full threat model, zeroization boundaries, and side-channel analysis, see [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## Supply chain integrity

```bash
node ./node_modules/fips-crypto/dist/verify-integrity.cjs   # verify WASM checksums after install
npm audit signatures               # verify npm provenance via Sigstore
```

The local verifier checks the two WASM binaries and their JS bindings against the included manifests. It assumes a trusted verifier and manifests. Check npm provenance against the expected repository, workflow and commit separately. See [SECURITY.md](SECURITY.md) for details.

## Validation and testing

- [NIST ACVP](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) key generation checks for all 18 standard parameter sets
- Interoperability checks for [libbitcoinpqc](https://github.com/cryptoquick/libbitcoinpqc/tree/616eb293205cd7e3c401e1710114a10dbd9d00b0/tests/vectors) ML-DSA-44 and SLH-DSA-SHA2-128s public keys and signatures
- Independent draft SHRINCS reference fixtures, P2MR construction vectors and negative tests
- v1 recovery regressions, Rust unit tests and installed-package smoke tests for CommonJS, ESM and TypeScript
- [Pre-release security review](docs/SECURITY-REVIEW.md), three browser engines and two-way OpenSSL interoperability for all 18 standard parameter sets

## Building from source

```bash
# Development tools include Rust, wasm-pack and Node.js 26 for interoperability tests
rustup target add wasm32-unknown-unknown

git clone https://github.com/fzheng/fips-crypto.git
cd fips-crypto
npm ci
npm run build
npm test
```

| Command | Description |
|---------|-------------|
| `npm run build` | Build Rust/WASM + TypeScript |
| `npm test` | Run the JavaScript and TypeScript tests |
| `npm run test:vectors` | Run cross-implementation and draft vector tests |
| `npm run test:pack` | Install a local tarball in a temporary project and test it |
| `npm run test:browser` | Run [browser checks](CONTRIBUTING.md#browser-and-release-checks) against a packed build |
| `npm run test:interop` | Compare with native Node.js 26 / OpenSSL |
| `node examples/bitcoin-proposals.mjs` | Run the offline Bitcoin example |
| `npm run test:coverage` | Tests with coverage |
| `cargo test` | Rust tests |
| `npm run bench` | Benchmarks |
| `npm run lint` | ESLint |

## Standards

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) &mdash; ML-KEM
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) &mdash; ML-DSA
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) &mdash; SLH-DSA
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) &mdash; Migration guidance

## Contributing

Contributions welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT

---

If this library is useful to your project, please consider giving it a star on GitHub.
