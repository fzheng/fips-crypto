/** Optional Node.js 26+ adapter. Keep Node built-ins outside browser entry points. */
import * as crypto from 'node:crypto';
import { versions } from 'node:process';
import { algorithmNames, type AlgorithmName, type CryptoProvider } from './providers.js';

// Build against the package's Node 20 type baseline. Keep the newer raw-key
// calls local to this adapter and @types/node out of consumer declarations.
interface NativeKey {
  readonly type: 'private';
  readonly asymmetricKeyType: string;
}

interface NativeCrypto {
  generateKeyPairSync(name: string): {
    publicKey: { export(options: { format: 'raw-public' }): Uint8Array };
    privateKey: NativeKey;
  };
  createPublicKey(options: { key: Uint8Array; format: 'raw-public'; asymmetricKeyType: string }): object;
  sign(digest: null, message: Uint8Array, options: { key: NativeKey; context: Uint8Array }): Uint8Array;
  verify(digest: null, message: Uint8Array, options: { key: object; context: Uint8Array },
         signature: Uint8Array): boolean;
  encapsulate(key: object): { ciphertext: Uint8Array; sharedKey: Uint8Array };
  decapsulate(key: NativeKey, ciphertext: Uint8Array): Uint8Array;
}

const native = crypto as unknown as NativeCrypto;
const available = Number(versions.node.split('.')[0]) >= 26 &&
  typeof native.encapsulate === 'function' && typeof native.decapsulate === 'function';

// Keep direct JavaScript adapter calls inside the same advertised set.
// A Node KeyObject carries its own algorithm, so check it before dispatch.
function requireAlgorithm(name: AlgorithmName, kind?: 'kem' | 'signature') {
  if (!available || !algorithmNames.includes(name) ||
      (kind && name.startsWith('ML-KEM-') !== (kind === 'kem'))) {
    throw new TypeError('Unsupported native algorithm');
  }
}

function requirePrivateKey(name: AlgorithmName, key: NativeKey) {
  if (key?.type !== 'private' || key.asymmetricKeyType !== name.toLowerCase()) {
    throw new TypeError('Native key does not match the requested algorithm');
  }
}

function publicKey(name: AlgorithmName, key: Uint8Array) {
  return native.createPublicKey({ key, format: 'raw-public', asymmetricKeyType: name.toLowerCase() });
}

/** Use through createClient. Native errors propagate, including disabled OpenSSL algorithms. */
export const nodeProvider = Object.freeze<CryptoProvider<NativeKey>>({
  algorithms: available ? algorithmNames : Object.freeze([]),
  async keygen(name) {
    requireAlgorithm(name);
    const pair = native.generateKeyPairSync(name.toLowerCase());
    requirePrivateKey(name, pair.privateKey);
    return { publicKey: pair.publicKey.export({ format: 'raw-public' }), privateKey: pair.privateKey };
  },
  destroy() {
    // The client drops its reference. Node controls the lifetime of the KeyObject.
  },
  async sign(name, key, message, context) {
    requireAlgorithm(name, 'signature');
    requirePrivateKey(name, key);
    return native.sign(null, message, { key, context });
  },
  async verify(name, key, message, signature, context) {
    requireAlgorithm(name, 'signature');
    return native.verify(null, message, { key: publicKey(name, key), context }, signature);
  },
  async encapsulate(name, key) {
    requireAlgorithm(name, 'kem');
    const { ciphertext, sharedKey } = native.encapsulate(publicKey(name, key));
    return { ciphertext, sharedSecret: sharedKey };
  },
  async decapsulate(name, key, ciphertext) {
    requireAlgorithm(name, 'kem');
    requirePrivateKey(name, key);
    return native.decapsulate(key, ciphertext);
  },
});
