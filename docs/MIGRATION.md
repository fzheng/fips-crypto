# Migration guide

**Upgrading to 2.2.0?** Review calls that pass a second argument to ML-KEM encapsulation on the byte API. Standard keys, byte formats and key recovery stay compatible across 2.x. [Check your seed use](#upgrading-to-220).

**Upgrading from 2.0.x?** Keep your imports, keys and parameter sets. Version 2.1.0 changes how the application loads WASM. See the [2.x compatibility policy](../SECURITY.md#maintenance-and-compatibility) for what stays stable.

**Restoring 1.0.0 keys?** Check the [seed compatibility table](#upgrading-from-100-to-200) before generating anything.

## Upgrading to 2.2.0

Look for two-argument calls to `encapsulate` on the root, `/auto` and `/ml-kem` byte APIs. Check helpers that forward arguments from fixtures or configuration.

| Intent | What to call |
| --- | --- |
| Generate a new key | `client.keygen('ML-KEM-768')` or `ml_kem768.keygen()` |
| Start a live exchange | `client.encapsulate('ML-KEM-768', publicKey)` or `ml_kem768.encapsulate(publicKey)` |
| Restore an existing standard key | `ml_kem768.keygen(seed)` using an authenticated 64-byte backup for that exact key |
| Reproduce a known test vector | `encapsulateDeterministicForTests('ML-KEM-768', publicKey, testSeed)` from `fips-crypto/testing` |

The [provider client](PROVIDERS.md) takes an algorithm name and a public key. Its interface has no caller seed. With the byte API, **remove the second argument from every live exchange**. Supplying the same 32-byte value with the same recipient key repeats both the ciphertext and shared secret. If this happened in production, assess affected sessions, invalidate reused session material and follow your incident response process. An upgrade cannot change an earlier exchange.

Both 2.x distributions still accept `encapsulate(publicKey, seed)` for compatibility. Starting in 2.2.0, TypeScript marks this overload deprecated. An explicit `undefined` still requests fresh randomness. There is no runtime warning or automatic rewrite. The second argument is scheduled for removal in 3.0.0. **Key recovery is separate** and stays available through `keygen(seed)`. [Protect backups](INTEROPERABILITY.md#restoring-a-standard-key-from-a-seed) like private keys. Never share seed material across algorithms, parameter sets or protocols.

### Deterministic test vectors

In a test project using the **full** package, replace seeded byte API calls with the named test helper. Keep this import out of application code and bundles. The helper initializes WASM on demand, accepts `ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024` and returns the same `{ ciphertext, sharedSecret }` bytes as the old overload for a given test vector.

```js
import { encapsulateDeterministicForTests } from 'fips-crypto/testing';

export async function reproduceVector(publicKey, testSeed) {
  return encapsulateDeterministicForTests('ML-KEM-768', publicKey, testSeed);
}
```

Use disposable fixtures only. A missing seed or an input of the wrong type rejects with `TypeError`. A seed with the wrong byte length rejects with `INVALID_SEED_LENGTH`. Unsupported algorithm names reject with `RangeError`. The [standards-only archive](STANDARDS-BUILD.md) omits the helper. Test deployments of that archive with fresh-randomness round trips and peer interoperability checks.

## Choosing a distribution and provider

- Keep the full npm package if you need [Bitcoin research](BITCOIN.md), historical key recovery or the dedicated test helper. Importing only a standard subpath still includes the full WASM file.
- If policy excludes the optional implementations, [verify and install the standards-only tarball](STANDARDS-BUILD.md). Both distributions have the same package name and version. Check the lockfile source, integrity string and deployed asset hashes. Never mix files from the two builds.
- The existing standard APIs still work. To keep keys in an existing service, test the [provider interface](PROVIDERS.md) with disposable keys, pin the allowed algorithms and confirm your service's context and key policies. This API cannot move existing secrets into a new provider automatically.
- Record the [release evidence](GOVERNMENT.md) and your own interoperability, failure and rollback tests before replacing an existing component.

## Upgrading a browser build

1. Rebuild the application and worker entry points with a modern ES module target. The dynamically loaded web binding uses top-level `await`. Reading `.params` still works before loading WASM.
2. Use the [webpack, Vite or esbuild recipe](BROWSERS.md#browser-project). The new browser loader resolves the WASM file relative to its module. For esbuild, include the explicit copy step. Remove stale cached chunks and deploy the matching JS and WASM together.
3. Check MIME types, secure context, asset URLs and worker policy in staging. Re-run both successful and failed initialization in a fresh page.
4. For Node.js, include the full package when deploying. The Node loader now reads `dist/pkg/fips_crypto_wasm_bg.wasm` and verifies it before instantiation. A deployment that copied only `dist/pkg-node/` will be incomplete.

The package still has zero runtime npm dependencies. The comparison providers and browser build tools are development dependencies. See [measurements and methodology](PERFORMANCE.md).

## Hybrid migration

Start with the protocol and the capabilities of both peers. A hybrid exchange uses a traditional and a post-quantum component together. The protocol specifies how to combine the results, authenticate the handshake and handle failures. The standard entry points in `fips-crypto` provide individual KEM and signature operations. They do not implement TLS, a hybrid KEM, a combiner or composite signatures.

### TLS 1.3 with X25519MLKEM768

Use a TLS implementation that supports the group on **both** endpoints. For Node.js, check the build's supported groups and the [TLS configuration](https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions). A raw ML-KEM round trip cannot establish that a TLS connection negotiated the group.

| Bytes to budget | Client key share | Server key share |
| --- | --- | --- |
| ML-KEM-768 component | 1,184 (encapsulation key) | 1,088 (ciphertext) |
| X25519MLKEM768 | 1,216 | 1,120 |

These are the key exchange bytes before TLS framing. See [RFC 10024, sections 4.1 and 4.2](https://datatracker.ietf.org/doc/html/rfc10024#section-4.1).

1. In staging, verify the negotiated group on a complete handshake. Check certificate authentication independently. Hybrid key agreement does not change the certificate signature algorithm.
2. Test clients, proxies and servers with the larger handshake. Measure failures, retries and latency on real network paths.
3. Test a peer without the group. If hybrid negotiation is required, the connection must fail. Document and monitor any permitted fallback separately.

### Application protocols and signed data

Use the [two-way Node.js examples](INTEROPERABILITY.md) to check individual algorithms against another implementation. For a hybrid protocol, use its specified key schedule and message encoding. Avoid inventing a combiner or retrying a failed exchange with weaker settings.

When adding a second signature, agree on a versioned format that binds the algorithms, signer identities and exact signed bytes. Use the verification policy defined by that format. If it requires both signatures, test missing and invalid components separately. Keep trusted old public keys and version-specific verifiers for archived signatures.

## Upgrading from 1.0.0 to 2.0.0

**Check how your application stores keys before upgrading.** Version 2 corrects two seed expansion rules. Replaying the same bytes through the standard `keygen(seed)` can produce a different identity. The major version change keeps this out of normal 1.x semver updates.

| Stored material | What to do |
|---|---|
| Full encoded public and secret keys | Keep the original bytes. Valid existing key pairs work with the corresponding v2 signature or encapsulation operations. |
| Seed for ML-KEM-512, ML-KEM-768 or ML-KEM-1024 generated by 1.0.0 | Restore with `recoverV1KeyPair` using the original 64 bytes. |
| Seed for ML-DSA-44 or ML-DSA-87 generated by 1.0.0 | Restore with `recoverV1KeyPair` using the original 32 bytes. |
| Seed for ML-DSA-65 or any standard SLH-DSA set | Derivation is unchanged. Use that set's ordinary `keygen(seed)`. |
| New keys | Use the standard entry points with fresh randomness. Never generate new keys via recovery. |

## Mutable inputs in 1.0.0

The [1.0.0 auto wrappers](https://github.com/fzheng/fips-crypto/blob/24f9dd1bec6797516757d04faeebd54481621dc5/src/auto.ts) read byte arrays after asynchronous initialization. An application that immediately clears a seed, key or message can change the operation. On 1.0.0, keep inputs unchanged until the returned promise settles. Version 2 copies byte inputs synchronously when calling `fips-crypto/auto`.

Review any code that recycles buffers, especially pooled buffers and views of the same storage. If key generation could have used a predictable seed, treat those keys as compromised and rotate them. Review affected signatures and any encapsulations that used caller-supplied randomness. Upgrading cannot retroactively change keys or signatures. Calls with fresh internally generated random seeds do not have this seed-buffer issue.

Avoid shared, concurrently writable memory. A copy cannot guarantee a consistent snapshot while another thread writes the same bytes.

## Recover an affected seed

```ts
import { recoverV1KeyPair } from 'fips-crypto/legacy';

async function restore(seed: Uint8Array, trustedPublicKey: Uint8Array) {
  const keys = await recoverV1KeyPair('ML-KEM-768', seed);
  if (keys.publicKey.length !== trustedPublicKey.length ||
      !keys.publicKey.every((b, i) => b === trustedPublicKey[i])) {
    keys.secretKey.fill(0);
    throw new Error('Unexpected restored identity');
  }
  return keys;
}
```

The helper loads WASM automatically. It accepts only the five affected names in the table. It requires a `Uint8Array` of the exact seed length. Its output contains `publicKey` and `secretKey` byte arrays. Use a trusted original public key or fingerprint to confirm identity. Retain authenticated backup metadata including algorithm, version and derivation method. Do not overwrite the only backup, infer the derivation from the seed length, or send a seed to a remote service.

A matching public key cannot validate all private material. In particular the ML-KEM public key does not commit to the rejection secret `z`. Protect the integrity of the complete backup. Plan any rotation, redistribution of public keys and re-encryption under your own protocol. Keep access to the corresponding old decryption keys while old ciphertexts still exist.

## Why the outputs changed

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), Algorithm 13, derives the internal seeds with `G(d || k)`, where `k` is the one-byte module dimension. Version 1.0.0 used `G(d)`. Version 2 also reduces secret polynomial coefficients before encoding so zero residues are represented canonically. The recovery helper preserves the old encoding.
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), Algorithm 15, for η = 2 accepts nibbles below 15 and reduces modulo 5. Version 1.0.0 accepted only values below 5. This changes which stream bytes determine the secret for ML-DSA-44 and ML-DSA-87. ML-DSA-65 uses η = 4.

Version 2 checks ML-KEM public-key coefficients and the embedded public-key hash of decapsulation keys. A failed check raises `FipsCryptoError` with code `INVALID_KEY`. Do not bypass the check or silently replace a stored key. Correctly sized invalid ciphertexts still produce an implicit-rejection secret. A successful API call alone does not authenticate a ciphertext or peer.

Pass byte arrays to all cryptographic operations. Convert encoded strings explicitly, for example with `Buffer.from(hex, 'hex')` in Node.js after validating the encoding. The Bitcoin draft APIs are opt-in and require no changes to existing FIPS imports. See [Bitcoin post-quantum proposals](BITCOIN.md) for their limitations.
