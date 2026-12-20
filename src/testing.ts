/** Deterministic test vectors for the full distribution only. */
import { ml_kem512, ml_kem768, ml_kem1024 } from './auto.js';
import { checkSeed } from './bytes.js';
import type { MlKemEncapsulation, MlKemParams } from './types.js';

const encapsulators = {
  'ML-KEM-512': ml_kem512.encapsulate,
  'ML-KEM-768': ml_kem768.encapsulate,
  'ML-KEM-1024': ml_kem1024.encapsulate,
};

/**
 * Reproduce an ML-KEM test vector using a required 32-byte test seed.
 * The same public key and seed repeat both the ciphertext and shared secret.
 * Never use this function for live exchanges. Applications should call
 * `encapsulate(publicKey)` with fresh randomness supplied by the library.
 *
 * Snapshots inputs before automatically initializing WASM. Missing seeds
 * reject with TypeError and incorrect lengths reject with INVALID_SEED_LENGTH.
 */
export async function encapsulateDeterministicForTests(
  algorithm: MlKemParams['name'],
  publicKey: Uint8Array,
  seed: Uint8Array,
): Promise<MlKemEncapsulation> {
  if (typeof algorithm !== 'string' || !Object.hasOwn(encapsulators, algorithm)) {
    throw new RangeError('Unsupported ML-KEM parameter set');
  }
  // The 2.x overload treats undefined as a request for fresh randomness.
  if (seed === undefined) throw new TypeError('A 32-byte ML-KEM test seed is required');
  checkSeed(seed, 32, 'encapsulation');
  return encapsulators[algorithm](publicKey, seed);
}
