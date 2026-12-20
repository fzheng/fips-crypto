# Select a cryptographic provider

Use `createClient` to pin a backend and the exact standard parameter sets an application may use. The existing byte-oriented APIs are unchanged. The provider API works in both package distributions and covers ML-KEM, pure ML-DSA and pure SLH-DSA.

| Backend | Import | Private key location |
| --- | --- | --- |
| Rust/WASM with automatic initialization | `wasmProvider` from `fips-crypto/providers` | Expanded bytes in process memory |
| Node.js 26+ with the selected algorithms enabled | `nodeProvider` from `fips-crypto/node` | Node `KeyObject` managed by the runtime |
| Application-supplied HSM, KMS or other module adapter | `CryptoProvider<Key>` type from `fips-crypto/providers` | Determined by the adapter and device |

## Start with an explicit policy

```js
import { createClient, wasmProvider } from 'fips-crypto/providers';

const client = createClient(wasmProvider, ['ML-DSA-65']);
const { publicKey, privateKey } = await client.keygen('ML-DSA-65');
try {
  const message = new TextEncoder().encode('pilot document');
  const context = new TextEncoder().encode('example/v1');
  const signature = await client.sign(privateKey, message, context);
  const valid = await client.verify('ML-DSA-65', publicKey, message, signature, context);
  if (!valid) throw new Error('Signature rejected');
} finally {
  await client.destroy(privateKey);
}
```

For native Node operations, import `nodeProvider` separately and pass it to `createClient`. [Run the two-provider example](../examples/providers.mjs) with `node examples/providers.mjs` in a built checkout. It checks a context-bound signature and an ML-KEM-768 exchange across providers. The native adapter requires [Node's raw key APIs](https://nodejs.org/api/crypto.html#keyobjectexportoptions) introduced in Node 26. Older Node versions expose an empty algorithm list. The list reflects API availability. Local OpenSSL configuration can still reject operations. Both built-in providers do cryptographic work on the calling thread.

- Supply a trusted provider object directly. The client copies the allowlist and rejects unsupported names at construction. Inspect `algorithmNames` for all 18 case-sensitive names. A failure or missing operation rejects without switching providers.
- Use `client.encapsulate(name, publicKey)` to get `{ ciphertext, sharedSecret }` and `client.decapsulate(privateKey, ciphertext)` to recover the secret. Authenticate public keys, use protocol-defined key derivation and confirm the exchange. Implicit rejection can yield a secret for invalid ciphertext. Clear shared-secret arrays when finished.
- Public keys, signatures and ciphertexts use raw bytes. Context bytes must match exactly and are limited to 255 bytes. A failed signature check returns `false`. Malformed lengths, backend failures and policy violations reject the promise.
- Private handles work only with the issuing client and parameter set. Finish outstanding operations before calling `destroy`. It revokes the handle even when adapter cleanup fails. WASM clears its owned private array, and the Node adapter releases its reference. Copies and runtime storage may persist.

## Connect an existing signing service

This TypeScript sketch wraps a trusted, application-provided service. The service must authenticate callers, authorize each key reference, check key usage and return the raw public key of the exact immutable key version used for signing. Reject unsupported contexts or prehash modes. Never silently discard context.

```ts
import { createClient, type CryptoProvider } from 'fips-crypto/providers';

interface SigningService {
  openSigningKey(ref: string, algorithm: 'ML-DSA-65'):
    Promise<{ session: string, publicKey: Uint8Array }>;
  signPure(session: string, message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;
  close(session: string): Promise<void>;
}

export function createSigner(service: SigningService) {
  const adapter: CryptoProvider<string> = {
    algorithms: ['ML-DSA-65'],
    async open(name, ref) {
      if (name !== 'ML-DSA-65') throw new Error('Unsupported key type');
      const { session, publicKey } = await service.openSigningKey(ref, name);
      return { publicKey, privateKey: session };
    },
    sign: (_, session, data, ctx) => service.signPure(session, data, ctx),
    destroy: session => service.close(session),
  };
  return createClient(adapter, ['ML-DSA-65']);
}
```

Call `await client.open('ML-DSA-65', trustedReference)` instead of `keygen` with this adapter. Release the session in `finally`. This example permits signing only. A separate verifier must authenticate the public key. Provider adapters are trusted code with access to inputs and their own key material. Client checks apply only to calls through that client. Restrict access to raw adapters, key references and alternate APIs separately.

## Validation boundary

These providers supply software interfaces. The package has no FIPS 140 validation, ships no vendor SDK and never changes Node's FIPS configuration. A provider label, opaque handle or runtime mode cannot establish validation or hardware isolation. Check the [NIST CMVP record](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules), security policy, exact module version, operating environment and approved services. For an external deployment, document what crosses the module boundary, including any shared secrets, and test outage, authorization, key rotation and revocation behavior.
