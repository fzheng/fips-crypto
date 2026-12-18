# Security Model

> **Compliance scope:** fips-crypto implements the cryptographic algorithms specified in FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). It has not undergone FIPS 140-2 or FIPS 140-3 CMVP validation. The "FIPS" in the package name refers to the algorithm standards implemented, not to module-level validation status.

The standard algorithms, the [experimental Bitcoin module](BITCOIN.md) and [v1 seed recovery](MIGRATION.md) have separate interfaces. Only the first group targets NIST FIPS algorithms. All use the same WASM artifact except P2MR hashing, which uses Web Crypto.

See the [pre-release review](SECURITY-REVIEW.md) for verified fixes, test scope and open questions.

## Quantum Threat Context

Classical public-key cryptography (RSA, ECDSA, ECDH/X25519) is vulnerable to Shor's algorithm on a sufficiently powerful quantum computer. The specific threats:

| Classical algorithm | Used in | Quantum attack | fips-crypto replacement |
|---------------------|---------|----------------|------------------------|
| ECDSA and Schnorr on secp256k1 | Bitcoin transaction authorization | Private key recovery from public key | Protocol upgrade needed. SHRINCS remains a draft. |
| RSA signing | HTTPS, S/MIME, code signing | Factorization in polynomial time | ML-DSA (FIPS 204), SLH-DSA (FIPS 205) |
| RSA encryption | Key transport, S/MIME encryption | Factorization in polynomial time | ML-KEM (FIPS 203) |
| ECDH / X25519 | TLS key exchange, Signal Protocol | Shared secret recovery | ML-KEM (FIPS 203) |
| AES-256, SHA-256 | Symmetric encryption, hashing | Grover's gives ~128-bit equivalent | **Not considered at risk** at current key sizes |

Note: hash functions and symmetric ciphers are not known to be broken by quantum algorithms at standard key sizes, though future cryptanalytic advances cannot be ruled out. fips-crypto replaces the asymmetric primitives that are at risk, not hash functions.

See the [quantum-safe wallet example](../examples/quantum-safe-wallet.mjs) for a demonstration of replacing the ECDSA signature primitive in a cryptocurrency-style workflow. Note that a real blockchain migration would also require protocol-level changes (address derivation, serialization, consensus rules) beyond the cryptographic primitive swap.

## Bitcoin experiments

The [BIP 363 draft](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) specifies SHRINCS using a nonstandard SLH-DSA parameter set and a stateful FXMSS component. The algorithm and this implementation are experimental. The library signs statelessly, verifies either format and regenerates both public roots to validate imported secret keys. This checks structural consistency only. The caller must authenticate any imported key and track the 2^40 stateless signature budget across copies. Root regeneration cannot detect changes confined to `SK.prf`. Verification provides no guarantee of strong unforgeability or a unique mapping between messages and signatures in either direction. The [draft usage guidance](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md#usage-risks) discusses computation faults. This implementation lacks redundant intermediate-root checks. Keep it off signing devices exposed to such faults.

A compact signing API would require persistent rollback-resistant reservation of one-time leaves. Counter reuse can allow forgery. No such counter or signing operation is exposed. Generation and import cap balanced trees at depth 10 to bound CPU cost. Verification checks sizes, leaf index bounds, the WOTS+C constant sum and the authentication path. Even correct operations can block the event loop, so isolate CPU-intensive work and impose resource limits on untrusted requests.

[Draft BIP 360](https://bips.dev/360/) helpers check a Merkle commitment. They never validate a spend or execute scripts. Unupgraded nodes can treat a draft witness program as anyone-can-spend. Do not send coins to these outputs. P2MR alone cannot protect exposed public keys during a spend. See the [research and API notes](BITCOIN.md).

## Threat Model

The library provides signature and key encapsulation primitives. Applications must authenticate peer keys, bind operations to their protocol and handle key derivation and authenticated encryption. ML-KEM implicitly rejects altered ciphertexts of the correct length. This does not authenticate the peer or provide an application-level success signal.

Remote and local timing resistance remain unverified. Threats outside the guarantees of this library include the following.

- **Same-host side-channel attacks**: An attacker running code on the same machine may observe cache timing, power consumption, or electromagnetic emissions. WASM runtimes do not guarantee constant-time execution at the hardware level.
- **Spectre-class attacks**: Speculative execution vulnerabilities in the WASM engine or CPU.
- **Memory forensics**: After process termination, WASM linear memory pages may remain in swap or core dumps.
- **Compromised runtime**: If the JavaScript engine, WASM runtime, or operating system is compromised, no application-level defense helps.

## Constant-Time Operations

The Rust core uses fixed-structure arithmetic where practical. Some operations have variable work, and the library makes no general constant-time guarantee.

### ML-KEM (FIPS 203)

Sections 7.2 and 7.3 require key checks. Encapsulation rejects encoded public coefficients at or above 3329. Decapsulation checks the embedded public key against its stored SHA3-256 digest. Both fail with `INVALID_KEY` before use. These checks do not establish provenance or confirm key-pair consistency.

- **NTT/inverse NTT**: Fixed iteration count, no secret-dependent branches (`rust/src/primitives/ntt.rs`)
- **Polynomial arithmetic**: Barrett reduction and Montgomery multiplication with fixed execution paths
- **Decapsulation comparison** combines differences across every byte for fixed-size ciphertexts. Coefficient compression uses a compile-time reciprocal to avoid potentially variable-time division.
- **Implicit rejection** derives a pseudorandom fallback secret from the secret key and ciphertext.
- **Secret selection** uses a bit mask to select between the two candidate secrets.

### ML-DSA (FIPS 204)

- **NTT/inverse NTT**: ML-DSA-specific NTT over Z_q (q = 8,380,417) with fixed iteration structure (`rust/src/primitives/ntt.rs`)
- **Polynomial decompose/rounding**: Power2Round, Decompose, HighBits, LowBits, MakeHint, UseHint — all operate on each coefficient independently with no early exits (`rust/src/ml_dsa/polynomial.rs`)
- **Rejection sampling**: ExpandA, ExpandS, ExpandMask, SampleInBall use deterministic SHAKE-based expansion (`rust/src/ml_dsa/sampling.rs`)
- **Signing loop**: The rejection loop in signing does reveal the number of iterations (this is inherent to ML-DSA's design and specified in FIPS 204)
- Signing stops before the 16-bit mask nonce range could wrap. A malformed hint in a correctly sized signature resolves to `false` as required by [FIPS 204, Algorithm 8](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf#page=37). Invalid input lengths still produce API errors.

### SLH-DSA (FIPS 205)

- **Hash-based design** — SLH-DSA uses SHA-256, SHA-512 or SHAKE256. Signing and verification costs vary with the parameters and input.
- **WOTS+ chain computation** — The message digest determines how far each chain runs.
- **FORS tree construction**: Fixed tree height and width, no secret-dependent branching
- **Hypertree traversal**: Fixed number of layers and per-layer tree height
- **PRF and tweakable hash**: All hash calls use the same input size per address type, preventing length-based timing leaks

### Limitations

Compiler optimization, processor instructions, runtime compilation and garbage collection can affect timing. ML-DSA signing uses rejection sampling and norm checks that may exit early. Browser correctness tests do not measure timing leakage. Deployments with side-channel requirements need a platform-specific assessment.

## Memory Zeroization

### What is zeroized

The Rust core uses the [zeroize](https://crates.io/crates/zeroize) crate on key pairs and selected intermediate buffers.

- **ML-KEM key pairs**: Secret key bytes are overwritten with zeros when the Rust struct is dropped
- **ML-KEM encapsulation results**: Shared secret is zeroized on drop
- **ML-DSA key pairs**: Same zeroize-on-drop behavior
- **ML-DSA intermediate buffers**: Seed material (xi, rho', K) and signing intermediates (k_bytes, rnd, rho'') are explicitly zeroized before function return
- **SLH-DSA key pairs**: Same zeroize-on-drop behavior
- **SLH-DSA keygen intermediates**: Key material buffer is zeroized after extracting components
- **SHRINCS** — Rust key pairs, owned seed and secret inputs are cleared on drop. The JS wrapper makes a best-effort wipe of its temporary secret copies.
- **Recovery** — The Rust and JS wrappers clear their temporary seed copies. Callers still own their input seeds and returned keys.

The standard auto wrappers copy arguments before any asynchronous loading and overwrite the copies in a `finally` block. The Rust WASM shims take ownership of signing and decapsulation key buffers to erase them on drop. Selected WOTS+, FORS and signing buffers use the same approach. Avoid shared writable memory and enforce message sizes before calling the library. Allocation failure or a runtime trap can bypass cleanup.

### Remaining copies

- **JavaScript `Uint8Array` copies**: When WASM returns a secret key or shared secret to JavaScript, the bytes are copied into a `Uint8Array` in JS heap memory. The Rust side zeroizes its copy, but the JS copy is subject to garbage collection — there is no reliable way to zeroize it from JS, and the GC may have already copied the data internally.
- **WASM linear memory pages**: After WASM memory is freed but before the page is reclaimed by the OS, secret bytes may remain in the process's address space.
- **Swap and core dumps**: Neither Rust nor WASM can call `mlock()` to prevent pages from being written to disk.

### Recommendations

- For the highest secret handling assurance, minimize the lifetime of secret key `Uint8Array` objects in JavaScript. Overwrite them manually with zeros when done (acknowledging this is best-effort due to GC).
- If your threat model requires `mlock` or secure memory allocators, use a native crypto library instead of WASM.

## Random Number Generation

The Rust core uses the [getrandom](https://crates.io/crates/getrandom) crate with the `js` feature, which delegates to:

- **Node.js**: `crypto.getRandomValues()` (backed by the OS CSPRNG via OpenSSL or BoringSSL)
- **Browsers**: `crypto.getRandomValues()` (Web Crypto API, backed by the OS CSPRNG)

The library does not implement its own PRNG. All randomness comes from the platform's cryptographically secure random number generator.

Optional seeds enable deterministic tests. Omit them for fresh key generation. Never share a seed between algorithms, parameter sets or trees. The standard signers and SHRINCS use fresh randomness by default. SHRINCS alone accepts a fixed 16-byte OptRand for reference tests. The library does not silently switch to deterministic signing after a random-source failure.

Before regenerating old keys, read the [v1 migration guide](MIGRATION.md). Recovery intentionally reproduces historical nonstandard seed derivations and is unsuitable for key generation in new protocols.

## Supply Chain Integrity

### Build-time checksums

Every build generates SHA-256 checksums of the WASM binary and JS binding files (`checksums.sha256`). These checksums are included in the published npm package.

### Verification

```bash
node ./node_modules/fips-crypto/dist/verify-integrity.cjs

# Or from a local checkout after building
npm run verify:integrity
```

Both target directories and their fixed sets of binding files must be present. The verifier rejects missing, mismatched or malformed manifests and unexpected executable binding files. This check covers neither the complete npm archive nor the origin of the manifests.

### Runtime WASM integrity check

The Node.js build (`pkg-node/`) includes a runtime integrity guard. The build fails if it cannot install or confirm that guard. At build time, the SHA-256 hash of the WASM binary is computed and embedded directly in the JS loader file. At module load time, before `new WebAssembly.Module()` is called, the loader recomputes the hash of the file it just read from disk and compares it against the embedded constant. If they differ, the module throws immediately instead of executing unknown code.

The guard assumes a trusted Node loader. Browsers rely on the application to serve the reviewed WASM asset and JavaScript over a trusted channel. A syntactically valid replacement module could run under the same CSP.

### npm Provenance

Releases published via GitHub Actions use npm's `--provenance` flag, which creates a [Sigstore](https://www.sigstore.dev/) attestation linking the published package to the specific GitHub Actions workflow run, commit SHA, and repository. This is visible as a "Provenance" badge on the npm package page.

### Checksums vs. Provenance: Threat Boundaries

The local checksum and Node loader checks can detect an altered binary if their expected values are trusted. Anyone who replaces the package can also replace the manifests, loader and verifier.

Run `npm audit signatures` on the consuming project and check the expected repository, workflow and commit in the attestation. Provenance connects a published archive to a workflow. It cannot prove that the code is safe, or that a build runner or source repository was uncompromised. Protect release tags, require source review and keep the publishing identity out of the build job.
