# Bitcoin post-quantum proposals

**Research snapshot, December 17, 2026.** Use `fips-crypto/bitcoin` for offline experiments with disposable keys. **Never send bitcoin to an output produced here.** Bitcoin nodes that do not enforce the proposed witness rules can treat such an output as anyone-can-spend. This package cannot migrate a wallet, sign a Bitcoin transaction or activate a consensus rule.

## What changed in December

- **December 2–4.** Reports of new AI-assisted cryptographic research prompted a [market sell-off](https://apnews.com/article/1e6abba3256a98cad39f81ef2f42677d). The [joint US assessment](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/) described no immediate widespread threat. [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) retained confidence in its PQ standards and urged faster migration. Those reports did not establish a practical quantum break of Bitcoin.
- **December 7.** Bitcoin developers [outlined an upgrade](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) using a Merkle tree of scripts, hash-based SHRINCS signatures and a larger elliptic curve.
- **December 10–15.** The SHRINCS authors [submitted a specification](https://github.com/bitcoin/bips/pull/2407). It received the number **BIP 363** on December 15. The draft defines signature bytes and algorithms. Script integration and activation remain separate decisions.
- **December 17.** The revised [Waystone proposal](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789) uses P2MR with options for SHRINCS, P-521 and hybrid signatures, including combinations with secp256k1. It drops the earlier mandatory disabling mechanism and backup requirement. P-521 is a classical elliptic curve. A spending path secured solely by P-521 would still face a sufficiently powerful quantum computer.

Bitcoin uses secp256k1 for both ECDSA and [BIP 340 Schnorr](https://bips.dev/340/). An exposed public key presents a long-term risk if a capable attacker can recover its secret. Committing to a script tree can conceal the key until the script is revealed. A spend that then relies on a classical signature can still be vulnerable during the confirmation window. These are different problems.

| Proposal | Purpose | Library scope |
|---|---|---|
| [BIP 360 v0.13.0](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360.mediawiki) | Pay-to-Merkle-Root removes the Taproot key path | Compute and check script commitments |
| [BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) | Draft migration and sunset policy | No policy or deadlines implemented |
| [BIP 363 v0.2.0](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) | Semi-stateful hash-based signature scheme | Generate keys, sign statelessly and verify both paths |
| [Waystone](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789) | Proposed integration into Bitcoin Script | No key prefixes, hybrids, opcodes, sighashes, addresses, transaction or witness construction |

## How this relates to NIST

[NIST's PQC program](https://csrc.nist.gov/projects/post-quantum-cryptography) lists ML-KEM, ML-DSA and SLH-DSA as the principal finalized standards. [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) covers migration. Falcon and HQC remain in standardization. [SP 800-230](https://csrc.nist.gov/pubs/sp/800/230/ipd) proposes additional limited-use SLH-DSA sets. This package keeps the 18 FIPS 203/204/205 parameter sets separate from the Bitcoin drafts. It has no CMVP validation.

SHRINCS uses SHA-256. Its stateless component reuses SLH-DSA operations with different parameters (height 45, five layers, ten FORS trees of height 13) and a distinct message binding. Its other component uses WOTS+C one-time keys in a flexible Merkle tree (FXMSS). A SHRINCS key commits to both roots. FIPS 205 signatures and SHRINCS signatures cannot be substituted for each other.

For experiments with [libbitcoinpqc](https://github.com/cryptoquick/libbitcoinpqc/tree/616eb293205cd7e3c401e1710114a10dbd9d00b0), use `ml_dsa44` or `slh_dsa_sha2_128s` from `fips-crypto/auto` with the original message and an empty context. Tests reproduce the C project's golden public keys from its test seeds and verify its signatures. For these vectors, the C interface receives at least 128 bytes and consumes the first 32 or 48 respectively. The JS key generators require those exact consumed lengths. The C signatures are deterministic and the JS signers use fresh randomness, so compare verification results. No C library, C ABI or wallet format is bundled.

The [standard byte formats and Node.js examples](INTEROPERABILITY.md) apply to ML-DSA and SLH-DSA. Use the separate draft formats below for SHRINCS and P2MR. Check the [compatibility policy](../SECURITY.md#maintenance-and-compatibility) when comparing draft revisions.

Version 2.2.0 keeps the same draft formats in the full npm package. The [standards-only build](STANDARDS-BUILD.md) excludes both drafts, and the [provider interface](PROVIDERS.md) accepts only standard algorithms. See the [Bitcoin bundle size](PERFORMANCE.md#browser-bundle-sizes) and [browser deployment guide](BROWSERS.md). P2MR uses Web Crypto. SHRINCS loads the shared WASM binary. The worker demos use standard ML-DSA-65 and do not sign Bitcoin transactions.

## SHRINCS API

```ts
import { shrincs } from 'fips-crypto/bitcoin';

const { publicKey, secretKey } = await shrincs.keygen();
const message = new TextEncoder().encode('offline experiment');
const context = new TextEncoder().encode('example/v1');
try {
  const signature = await shrincs.sign(secretKey, message, context);
  console.log(await shrincs.verify(publicKey, message, signature, context)); // true
  console.log(await shrincs.verify(publicKey, message, signature));          // false
} finally {
  secretKey.fill(0);
}
```

All binary values are `Uint8Array` objects. Node Buffers work too. The module loads WASM on demand. Key generation and signing do CPU-intensive synchronous work once loaded. Use a worker for latency-sensitive applications.

| Operation | Details |
|---|---|
| `await shrincs.keygen(seed?, tree?)` | Returns `{ publicKey, secretKey }`. Default is fresh randomness and `{ shape: 'UXMSS', depth: 255 }`. Test seeds are exactly 48 bytes. |
| `await shrincs.sign(secretKey, message, context?, optRand?)` | Checks the stored roots by regenerating the key and emits a 5,777-byte signature starting with `0xff`. The default is fresh hedging randomness. For test vectors only, supply 16 bytes of OptRand. Supplying the first 16 public-key bytes reproduces the Python deterministic mode. |
| `await shrincs.verify(publicKey, message, signature, context?)` | Accepts stateless signatures and 548–4,615-byte stateful signatures. Malformed encodings, excessive context length and failed checks return `false`. |
| `shrincs.params` | Frozen size constants, draft revision and stateless signature budget. |

- Public keys are 48 bytes (`PK.seed || sl_root || sf_root`). Secret keys are 82 bytes (`SK.seed || SK.prf || PK.seed || sl_root || structure || sf_root`). The structure is two bytes, shape then depth. UXMSS (0) supports depths 1–255. BXMSS (1) requires exponential work, so this implementation limits generation and imported signing keys to depths 1–10. Verification accepts the full draft encoding independently of tree shape.
- Context defaults to empty and can contain up to 255 bytes. Use distinct contexts for different protocols. Never reuse a seed across algorithms or trees. The draft limits stateless use to 2^40 signatures per key across all copies. The library has no persistent usage tracker.
- Authenticate the entire imported secret key. Recomputing both roots cannot detect changes confined to `SK.prf` at offsets 16–31. Bound message sizes and request rates before invoking these operations.
- The [draft usage risks](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md#usage-risks) include potential verification of one signature for multiple messages. Do not use signatures as unique message identifiers. The signer lacks redundant intermediate-root checks for fault-prone hardware.
- **No stateful signing.** Reusing a one-time key for different messages can enable forgery. A signer would need to durably reserve each unused leaf before signing, serialize concurrent requests and prevent rollback after crashes or restores. See the [authors' state guide](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/docs/state.md). There is no counter parameter in this API.
- Invalid signing keys, seed lengths or signing contexts raise `FipsCryptoError`. An unsupported tree or wrong OptRand length raises `RangeError`. Non-byte arrays raise `TypeError`. Runtime and entropy failures propagate. The draft and this implementation are experimental and unaudited. See the [security model](SECURITY-MODEL.md).

## P2MR API

```ts
import { p2mr } from 'fips-crypto/bitcoin';

// Both test scripts start with OP_RETURN. Never fund these outputs.
const script = Uint8Array.of(0x6a, 0x01, 0x41);
const sibling = await p2mr.leafHash(Uint8Array.of(0x6a, 0x01, 0x42));
const root = await p2mr.branchHash(await p2mr.leafHash(script), sibling);
const output = p2mr.scriptPubKey(root);
const proof = p2mr.controlBlock([sibling]);
console.log(await p2mr.verifyCommitment(output, script, proof)); // true
```

- `leafHash(script, leafVersion = 0xc0)` adds the even version byte and CompactSize length, then computes the tagged TapLeaf hash. Use raw script bytes. Other versions are for commitment experiments only.
- `branchHash(left, right)` lexicographically sorts two 32-byte hashes before the tagged TapBranch hash. Hashing is asynchronous and uses Web Crypto, which requires a secure context in browsers.
- `scriptPubKey(root)` returns the 34-byte witness program script `52 20 || root`. `controlBlock(path = [], leafVersion = 0xc0)` sets the required low bit and appends up to 128 sibling hashes from leaf to root. Both functions are synchronous.
- `await verifyCommitment(output, script, control)` checks inclusion only. It returns `false` for malformed proof or output bytes. It does not interpret scripts or authorize a spend. Construction helpers reject invalid sizes and versions with `RangeError` and wrong input types with `TypeError`.

Run [the offline example](../examples/bitcoin-proposals.mjs) after building. See [contributing](../CONTRIBUTING.md) for reference tests and fixture regeneration.
