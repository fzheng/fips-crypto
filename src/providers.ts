/** Explicit provider selection for the standard algorithms. No provider fallback. */
import * as wasm from './auto.js';
import { checkBytes, checkContext } from './bytes.js';
import type { MlKemEncapsulation } from './types.js';

// Keep subsequent edits to /auto's public metadata or functions out of this adapter.
function snapshot<T extends Record<string, { params: object }>>(registry: T): T {
  return Object.fromEntries(Object.entries(registry).map(([name, algorithm]) => [
    name, { ...algorithm, params: { ...algorithm.params } },
  ])) as T;
}

const kems = snapshot({
  'ML-KEM-512': wasm.ml_kem512,
  'ML-KEM-768': wasm.ml_kem768,
  'ML-KEM-1024': wasm.ml_kem1024,
});

const signatures = snapshot({
  'ML-DSA-44': wasm.ml_dsa44,
  'ML-DSA-65': wasm.ml_dsa65,
  'ML-DSA-87': wasm.ml_dsa87,
  'SLH-DSA-SHA2-128s': wasm.slh_dsa_sha2_128s,
  'SLH-DSA-SHA2-128f': wasm.slh_dsa_sha2_128f,
  'SLH-DSA-SHA2-192s': wasm.slh_dsa_sha2_192s,
  'SLH-DSA-SHA2-192f': wasm.slh_dsa_sha2_192f,
  'SLH-DSA-SHA2-256s': wasm.slh_dsa_sha2_256s,
  'SLH-DSA-SHA2-256f': wasm.slh_dsa_sha2_256f,
  'SLH-DSA-SHAKE-128s': wasm.slh_dsa_shake_128s,
  'SLH-DSA-SHAKE-128f': wasm.slh_dsa_shake_128f,
  'SLH-DSA-SHAKE-192s': wasm.slh_dsa_shake_192s,
  'SLH-DSA-SHAKE-192f': wasm.slh_dsa_shake_192f,
  'SLH-DSA-SHAKE-256s': wasm.slh_dsa_shake_256s,
  'SLH-DSA-SHAKE-256f': wasm.slh_dsa_shake_256f,
});

const standard = { ...kems, ...signatures };
export type KemName = keyof typeof kems;
export type SignatureName = keyof typeof signatures;
export type AlgorithmName = KemName | SignatureName;
export const algorithmNames = Object.freeze(Object.keys(standard) as AlgorithmName[]);

export interface ProviderKeyPair<Key> {
  publicKey: Uint8Array;
  privateKey: Key;
}

/**
 * Trusted adapter interface. Key is provider-owned, e.g. a remote key reference.
 * Implement only permitted operations. The client rejects missing operations.
 * Release a session reference in destroy, without deleting a persistent key.
 * Transfer ownership of shared secrets to the client in dedicated writable
 * byte arrays. Never overlap their storage with ciphertext bytes.
 */
export interface CryptoProvider<Key> {
  readonly algorithms: readonly AlgorithmName[];
  keygen?(algorithm: AlgorithmName): Promise<ProviderKeyPair<Key>>;
  open?(algorithm: AlgorithmName, reference: string): Promise<ProviderKeyPair<Key>>;
  destroy(key: Key): void | Promise<void>;
  sign?(algorithm: SignatureName, key: Key, message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;
  verify?(algorithm: SignatureName, publicKey: Uint8Array, message: Uint8Array,
          signature: Uint8Array, context: Uint8Array): Promise<boolean>;
  encapsulate?(algorithm: KemName, publicKey: Uint8Array): Promise<MlKemEncapsulation>;
  decapsulate?(algorithm: KemName, key: Key, ciphertext: Uint8Array): Promise<Uint8Array>;
}

/** Use through createClient. The underlying adapter owns expanded keys in JS memory. */
export const wasmProvider: Readonly<CryptoProvider<Uint8Array>> = Object.freeze<CryptoProvider<Uint8Array>>({
  algorithms: algorithmNames,
  async keygen(algorithm) {
    const { publicKey, secretKey } = await standard[algorithm].keygen();
    return { publicKey, privateKey: secretKey };
  },
  destroy(key) { key.fill(0); },
  sign: (name, key, message, context) => signatures[name].sign(key, message, context),
  verify: (name, pk, message, signature, context) => signatures[name].verify(pk, message, signature, context),
  encapsulate: (name, pk) => kems[name].encapsulate(pk),
  decapsulate: (name, key, ct) => kems[name].decapsulate(key, ct),
});

declare const brand: unique symbol;
/** Opaque, scoped to the issuing client. Copies and serialized handles are unusable. */
export interface PrivateKey {
  readonly algorithm: AlgorithmName;
  readonly [brand]: never;
}

export interface CryptoClient {
  keygen(name: AlgorithmName): Promise<ProviderKeyPair<PrivateKey>>;
  open(name: AlgorithmName, reference: string): Promise<ProviderKeyPair<PrivateKey>>;
  destroy(handle: PrivateKey): Promise<void>;
  sign(handle: PrivateKey, message: Uint8Array, context?: Uint8Array): Promise<Uint8Array>;
  verify(name: SignatureName, publicKey: Uint8Array, message: Uint8Array,
         signature: Uint8Array, context?: Uint8Array): Promise<boolean>;
  encapsulate(name: KemName, publicKey: Uint8Array): Promise<MlKemEncapsulation>;
  decapsulate(handle: PrivateKey, ciphertext: Uint8Array): Promise<Uint8Array>;
}

function checked(bytes: Uint8Array, length?: number): Uint8Array {
  checkBytes(bytes);
  if (length !== undefined && bytes.length !== length) throw new RangeError(`Expected ${length} bytes`);
  return bytes;
}

// Snapshot caller inputs before yielding. Return public outputs in exact-sized
// arrays so their backing storage cannot expose adjacent adapter-owned bytes.
function copy(bytes: Uint8Array, length?: number) {
  return new Uint8Array(checked(bytes, length));
}

function contextBytes(context?: Uint8Array) {
  checkContext(context);
  return context === undefined ? new Uint8Array() : new Uint8Array(context);
}

function wipeRejectedSecret(secret: Uint8Array) {
  // A malformed adapter result may also contain a detached or non-byte view.
  try {
    Uint8Array.prototype.fill.call(secret, 0);
  } catch {
    // Preserve the original validation error.
  }
}

function signatureName(name: AlgorithmName): asserts name is SignatureName {
  if (!Object.hasOwn(signatures, name)) throw new TypeError('Expected a signature algorithm');
}

function kemName(name: AlgorithmName): asserts name is KemName {
  if (!Object.hasOwn(kems, name)) throw new TypeError('Expected a KEM algorithm');
}

/**
 * Pin one trusted provider and an explicit allowlist. No global configuration,
 * implicit retries, deterministic seeds, private-key exports or draft algorithms.
 */
export function createClient<Key>(
  provider: CryptoProvider<Key>, algorithms: readonly AlgorithmName[],
): Readonly<CryptoClient> {
  if (typeof provider?.destroy !== 'function' || !Array.isArray(provider.algorithms)) {
    throw new TypeError('Invalid crypto provider');
  }
  if (!Array.isArray(algorithms) || !algorithms.length) throw new TypeError('An algorithm allowlist is required');
  const allowed = new Set<AlgorithmName>(algorithms);
  for (const name of allowed) {
    if (!algorithmNames.includes(name) || !provider.algorithms.includes(name)) {
      throw new Error('Unsupported provider algorithm');
    }
  }
  // Pin both the methods and their receiver. Adding an operation later must
  // not expand a client's permissions or redirect an existing key handle.
  const keygen = provider.keygen?.bind(provider);
  const open = provider.open?.bind(provider);
  const destroy = provider.destroy.bind(provider);
  const sign = provider.sign?.bind(provider);
  const verify = provider.verify?.bind(provider);
  const encapsulate = provider.encapsulate?.bind(provider);
  const decapsulate = provider.decapsulate?.bind(provider);
  const keys = new WeakMap<PrivateKey, { key: Key, active: number, drained?: () => void }>();

  function authorize(name: AlgorithmName) {
    if (!allowed.has(name)) throw new Error('Algorithm outside client allowlist');
  }

  function lookup(handle: PrivateKey) {
    const entry = keys.get(handle);
    if (!entry) throw new Error('Unknown or destroyed private key');
    return entry;
  }

  // Register before calling an adapter, including adapters that yield before
  // using the key. Releasing the last operation unblocks a pending destroy.
  async function useKey(handle: PrivateKey, operation: (key: Key) => Promise<Uint8Array>) {
    const entry = lookup(handle);
    entry.active++;
    try {
      return await operation(entry.key);
    } finally {
      if (--entry.active === 0) entry.drained?.();
    }
  }

  async function retain(name: AlgorithmName, pair: ProviderKeyPair<Key>) {
    const key = pair.privateKey;
    if (key == null) throw new TypeError('Missing provider private key');
    try {
      const publicKey = copy(pair.publicKey, standard[name].params.publicKeyBytes);
      const privateKey = Object.freeze({ algorithm: name }) as PrivateKey;
      keys.set(privateKey, { key, active: 0 });
      return { publicKey, privateKey };
    } catch (error) {
      await destroy(key);
      throw error;
    }
  }

  return Object.freeze({
    async keygen(name: AlgorithmName) {
      authorize(name);
      if (!keygen) throw new Error('Provider does not support keygen');
      return retain(name, await keygen(name));
    },
    async open(name: AlgorithmName, reference: string) {
      authorize(name);
      if (!open) throw new Error('Provider does not support open');
      if (typeof reference !== 'string' || !reference) throw new TypeError('Expected a key reference');
      return retain(name, await open(name, reference));
    },
    async destroy(handle: PrivateKey) {
      const entry = lookup(handle);
      keys.delete(handle);
      if (entry.active) await new Promise<void>(resolve => { entry.drained = resolve; });
      await destroy(entry.key);
    },
    sign(handle: PrivateKey, message: Uint8Array, context?: Uint8Array) {
      return useKey(handle, async key => {
        const name = handle.algorithm;
        signatureName(name);
        if (!sign) throw new Error('Provider does not support sign');
        const signature = await sign(name, key, copy(message), contextBytes(context));
        return copy(signature, signatures[name].params.signatureBytes);
      });
    },
    async verify(name: SignatureName, publicKey: Uint8Array, message: Uint8Array,
                 signature: Uint8Array, context?: Uint8Array) {
      authorize(name);
      signatureName(name);
      if (!verify) throw new Error('Provider does not support verify');
      const params = signatures[name].params;
      const valid = await verify(name, copy(publicKey, params.publicKeyBytes), copy(message),
        copy(signature, params.signatureBytes), contextBytes(context));
      if (typeof valid !== 'boolean') throw new TypeError('Expected a boolean verification result');
      return valid;
    },
    async encapsulate(name: KemName, publicKey: Uint8Array) {
      authorize(name);
      kemName(name);
      if (!encapsulate) throw new Error('Provider does not support encapsulate');
      const params = kems[name].params;
      const { ciphertext, sharedSecret } = await encapsulate(name, copy(publicKey, params.publicKeyBytes));
      try {
        checked(sharedSecret, params.sharedSecretBytes);
        checked(ciphertext, params.ciphertextBytes);
        if (ciphertext.buffer === sharedSecret.buffer &&
            ciphertext.byteOffset < sharedSecret.byteOffset + params.sharedSecretBytes &&
            sharedSecret.byteOffset < ciphertext.byteOffset + params.ciphertextBytes) {
          throw new Error('Overlapping ciphertext and shared secret');
        }
        return { ciphertext: new Uint8Array(ciphertext), sharedSecret };
      } catch (error) {
        wipeRejectedSecret(sharedSecret);
        throw error;
      }
    },
    decapsulate(handle: PrivateKey, ciphertext: Uint8Array) {
      return useKey(handle, async key => {
        const name = handle.algorithm;
        kemName(name);
        if (!decapsulate) throw new Error('Provider does not support decapsulate');
        const params = kems[name].params;
        const secret = await decapsulate(name, key, copy(ciphertext, params.ciphertextBytes));
        try {
          return checked(secret, params.sharedSecretBytes);
        } catch (error) {
          wipeRejectedSecret(secret);
          throw error;
        }
      });
    },
  });
}
