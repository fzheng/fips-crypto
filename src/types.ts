/**
 * @fileoverview Type definitions for fips-crypto library.
 *
 * This file contains all TypeScript type definitions, interfaces, and error
 * classes used throughout the fips-crypto library.
 *
 * ## Type Categories
 *
 * 1. **Common Types**: Shared across all algorithms (KeyPair, etc.)
 * 2. **ML-KEM Types**: Key encapsulation specific (FIPS 203)
 * 3. **ML-DSA Types**: Digital signature specific (FIPS 204)
 * 4. **SLH-DSA Types**: Hash-based signature specific (FIPS 205)
 * 5. **Error Types**: Custom error classes and codes
 *
 * @author Feng Zheng
 * @license MIT
 * @see https://github.com/fzheng/fips-crypto
 */

// =============================================================================
// Common Types
// =============================================================================

/**
 * Raw key bytes for one parameter set. Store the parameter set name alongside
 * the keys. Decode SPKI or PKCS#8 with a trusted parser first. If the parser
 * returns a private seed, restore the key with the matching keygen method.
 */
export interface KeyPair {
  /** Raw encapsulation or verification key. Authenticate its source before use. */
  publicKey: Uint8Array;
  /** Full decapsulation or signing key. Keep this and any generation seed secret. */
  secretKey: Uint8Array;
}

// =============================================================================
// ML-KEM Types (FIPS 203)
// =============================================================================

/**
 * ML-KEM key pair for key encapsulation.
 *
 * The secret key is the expanded FIPS 203 decapsulation key.
 *
 * @example
 * ```typescript
 * const keypair: MlKemKeyPair = await ml_kem768.keygen();
 * // Share keypair.publicKey with others
 * // Keep keypair.secretKey confidential
 * ```
 */
export interface MlKemKeyPair extends KeyPair {}

/**
 * Result of ML-KEM encapsulation operation.
 *
 * Send the ciphertext to the recipient. Keep the shared secret local and
 * follow your protocol's key derivation and authentication requirements.
 *
 * @example
 * ```typescript
 * const encap: MlKemEncapsulation = await ml_kem768.encapsulate(publicKey);
 * // Send only encap.ciphertext to the recipient.
 * ```
 */
export interface MlKemEncapsulation {
  /** The ciphertext to send to the key holder */
  ciphertext: Uint8Array;
  /** The 32-byte shared secret for use by the protocol. */
  sharedSecret: Uint8Array;
}

/**
 * ML-KEM parameter set configuration.
 *
 * Defines the sizes and security level for each ML-KEM variant.
 * These values match the FIPS 203 specification.
 *
 * @property name - Parameter set identifier
 * @property securityCategory - NIST security category (1, 3, or 5)
 * @property publicKeyBytes - Size of public key in bytes
 * @property secretKeyBytes - Size of secret key in bytes
 * @property ciphertextBytes - Size of ciphertext in bytes
 * @property sharedSecretBytes - Size of shared secret (always 32)
 */
export interface MlKemParams {
  /** Parameter set name (e.g., 'ML-KEM-768') */
  name: 'ML-KEM-512' | 'ML-KEM-768' | 'ML-KEM-1024';
  /** NIST security category (1, 3, or 5) */
  securityCategory: 1 | 3 | 5;
  /** Public key size in bytes */
  publicKeyBytes: number;
  /** Secret key size in bytes */
  secretKeyBytes: number;
  /** Ciphertext size in bytes */
  ciphertextBytes: number;
  /** Shared secret size (always 32 bytes) */
  sharedSecretBytes: 32;
}

/**
 * ML-KEM algorithm interface.
 *
 * Methods always return promises. Once loaded, WASM runs on the calling thread.
 * Incorrect byte-array types reject with TypeError.
 *
 * @example
 * ```typescript
 * import { ml_kem768 } from 'fips-crypto/auto';
 *
 * // Use the algorithm
 * const { publicKey, secretKey } = await ml_kem768.keygen();
 * const { ciphertext, sharedSecret } = await ml_kem768.encapsulate(publicKey);
 * const recovered = await ml_kem768.decapsulate(secretKey, ciphertext);
 *
 * // Check parameters
 * console.log(ml_kem768.params.publicKeyBytes); // 1184
 * ```
 */
export interface MlKemAlgorithm {
  /**
   * Generate a key pair with fresh randomness by omitting the seed.
   *
   * @param seed - 64 bytes for deterministic tests or restoring a trusted seed backup.
   * @remarks Treat a backup seed as a private key. Keep it specific to one
   * parameter set and protocol. For 1.0.0 seeds, see the migration guide.
   * @returns Raw public and expanded secret keys.
   * @throws {FipsCryptoError} If WASM is uninitialized or the seed length is invalid.
   */
  keygen(seed?: Uint8Array): Promise<MlKemKeyPair>;

  /**
   * Encapsulate a shared secret using fresh randomness on every call.
   *
   * @param publicKey - Recipient's authenticated raw encapsulation key.
   * @returns Raw ciphertext and a 32-byte shared secret.
   * @throws {FipsCryptoError} If input lengths or the public key encoding are invalid.
   */
  encapsulate(publicKey: Uint8Array): Promise<MlKemEncapsulation>;

  /**
   * @deprecated The second argument is scheduled for removal in 3.0.
   * Applications should call `encapsulate(publicKey)`. For test vectors use
   * `encapsulateDeterministicForTests` from the full package's `fips-crypto/testing`.
   * Reusing a 32-byte seed with the same public key repeats the shared secret
   * and ciphertext. Explicit `undefined` still requests fresh randomness in 2.x.
   */
  encapsulate(
    publicKey: Uint8Array,
    seed?: Uint8Array
  ): Promise<MlKemEncapsulation>;

  /**
   * Decapsulate with the expanded secret key. ML-KEM's implicit rejection
   * returns a secret even for invalid ciphertexts of the expected length.
   * The result alone cannot authenticate the exchange.
   *
   * @param secretKey - Full decapsulation key returned by keygen.
   * @param ciphertext - Raw ciphertext from encapsulation.
   * @returns A 32-byte shared secret.
   * @throws {FipsCryptoError} If lengths or the embedded public-key hash are invalid.
   */
  decapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array>;

  /** Parameter set configuration */
  params: MlKemParams;
}

// =============================================================================
// ML-DSA Types (FIPS 204)
// =============================================================================

/**
 * ML-DSA key pair for digital signatures.
 *
 * Contains the signing key (secret) and verification key (public).
 */
export interface MlDsaKeyPair extends KeyPair {}

/**
 * ML-DSA parameter set configuration.
 *
 * Defines the sizes and security level for each ML-DSA variant.
 *
 * @property name - Parameter set identifier
 * @property securityCategory - NIST security category (2, 3, or 5)
 * @property publicKeyBytes - Size of verification key in bytes
 * @property secretKeyBytes - Size of signing key in bytes
 * @property signatureBytes - Size of signature in bytes
 */
export interface MlDsaParams {
  /** Parameter set name (e.g., 'ML-DSA-65') */
  name: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
  /** NIST security category (2, 3, or 5) */
  securityCategory: 2 | 3 | 5;
  /** Public (verification) key size in bytes */
  publicKeyBytes: number;
  /** Secret (signing) key size in bytes */
  secretKeyBytes: number;
  /** Signature size in bytes */
  signatureBytes: number;
}

/**
 * ML-DSA algorithm interface.
 *
 * Methods always return promises. Once loaded, WASM runs on the calling thread.
 * Incorrect byte-array types reject with TypeError.
 */
export interface MlDsaAlgorithm {
  /**
   * Generate a key pair with fresh randomness by omitting the seed.
   *
   * @param seed - 32 bytes for deterministic tests or restoring a trusted seed backup.
   * @remarks Treat a backup seed as a private key. Keep it specific to one
   * parameter set and protocol. For 1.0.0 ML-DSA-44 or ML-DSA-87 seeds, see the migration guide.
   * @returns Raw public and expanded secret keys.
   */
  keygen(seed?: Uint8Array): Promise<MlDsaKeyPair>;

  /**
   * Sign the exact message bytes with fresh randomness.
   *
   * @param secretKey - Expanded signing key returned by keygen.
   * @param message - Original message bytes for pure ML-DSA.
   * @param context - Up to 255 bytes. Defaults to empty.
   * @returns Raw signature bytes.
   */
  sign(
    secretKey: Uint8Array,
    message: Uint8Array,
    context?: Uint8Array
  ): Promise<Uint8Array>;

  /**
   * Verify a signature.
   *
   * @param publicKey - Signer's trusted raw verification key.
   * @param message - Exact bytes that were signed.
   * @param signature - Raw signature bytes.
   * @param context - Same bytes used for signing, up to 255 bytes. Defaults to empty.
   * @returns A promise resolving to true for a valid signature or false for a failed check.
   * @throws {FipsCryptoError} Invalid key, signature or context lengths reject the promise.
   */
  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    context?: Uint8Array
  ): Promise<boolean>;

  /** Parameter set configuration */
  params: MlDsaParams;
}

// =============================================================================
// SLH-DSA Types (FIPS 205)
// =============================================================================

/**
 * SLH-DSA key pair for hash-based signatures.
 *
 * Contains the signing key (secret) and verification key (public).
 */
export interface SlhDsaKeyPair extends KeyPair {}

/**
 * SLH-DSA hash function type.
 *
 * - 'SHA2': Uses SHA-256 family (more widely implemented)
 * - 'SHAKE': Uses SHAKE256 (faster on some platforms)
 */
export type SlhDsaHash = 'SHA2' | 'SHAKE';

/**
 * SLH-DSA variant type.
 *
 * - 'f': Fast signing (larger signatures)
 * - 's': Small signatures (slower signing)
 */
export type SlhDsaVariant = 'f' | 's';

/**
 * SLH-DSA parameter set configuration.
 *
 * SLH-DSA has 12 parameter sets combining:
 * - Hash function: SHA2 or SHAKE
 * - Security level: 128, 192, or 256 bits
 * - Variant: 'f' (fast) or 's' (small)
 */
export interface SlhDsaParams {
  /** Full parameter set name (e.g., 'SLH-DSA-SHA2-192f') */
  name: string;
  /** Hash function used (SHA2 or SHAKE) */
  hash: SlhDsaHash;
  /** Security level in bits (128, 192, or 256) */
  securityLevel: 128 | 192 | 256;
  /** Variant: 'f' for fast signing, 's' for small signatures */
  variant: SlhDsaVariant;
  /** Public key size in bytes */
  publicKeyBytes: number;
  /** Secret key size in bytes */
  secretKeyBytes: number;
  /** Signature size in bytes */
  signatureBytes: number;
}

/**
 * SLH-DSA algorithm interface.
 *
 * Methods always return promises. Once loaded, WASM runs on the calling thread.
 * Incorrect byte-array types reject with TypeError.
 */
export interface SlhDsaAlgorithm {
  /**
   * Generate a key pair with fresh randomness by omitting the seed.
   *
   * @param seed - For deterministic tests or restoring a trusted seed backup.
   * Use 48, 72 or 96 bytes for levels 128, 192 or 256 respectively.
   * @remarks Treat a backup seed as a private key. Keep it specific to one
   * parameter set and protocol.
   * @returns Raw public and expanded secret keys.
   */
  keygen(seed?: Uint8Array): Promise<SlhDsaKeyPair>;

  /**
   * Sign the exact message bytes with fresh randomness.
   *
   * @param secretKey - Expanded signing key returned by keygen.
   * @param message - Original message bytes for pure SLH-DSA.
   * @param context - Up to 255 bytes. Defaults to empty.
   * @returns Raw signature bytes.
   */
  sign(
    secretKey: Uint8Array,
    message: Uint8Array,
    context?: Uint8Array
  ): Promise<Uint8Array>;

  /**
   * Verify a signature.
   *
   * @param publicKey - Signer's trusted raw verification key.
   * @param message - Exact bytes that were signed.
   * @param signature - Raw signature bytes.
   * @param context - Same bytes used for signing, up to 255 bytes. Defaults to empty.
   * @returns A promise resolving to true for a valid signature or false for a failed check.
   * @throws {FipsCryptoError} Invalid key, signature or context lengths reject the promise.
   */
  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    context?: Uint8Array
  ): Promise<boolean>;

  /** Parameter set configuration */
  params: SlhDsaParams;
}

// =============================================================================
// Error Types
// =============================================================================

/**
 * Custom error class for fips-crypto operations.
 *
 * Extends the standard Error class with an error code for programmatic
 * error handling.
 *
 * @example
 * ```typescript
 * try {
 *   await ml_kem768.encapsulate(invalidKey);
 * } catch (error) {
 *   if (error instanceof FipsCryptoError) {
 *     switch (error.code) {
 *       case 'INVALID_KEY_LENGTH':
 *         console.log('Wrong key size');
 *         break;
 *       case 'WASM_NOT_INITIALIZED':
 *         console.log('Call init() first');
 *         break;
 *     }
 *   }
 * }
 * ```
 */
export class FipsCryptoError extends Error {
  /**
   * Create a new FipsCryptoError.
   *
   * @param message - Human-readable error message
   * @param code - Machine-readable error code
   */
  constructor(
    message: string,
    public readonly code: string
  ) {
    super(message);
    this.name = 'FipsCryptoError';
  }
}

/**
 * Error codes for fips-crypto operations.
 *
 * Use these constants to check error types programmatically.
 */
export const ErrorCodes = {
  /** WASM initialization is missing or failed. */
  WASM_NOT_INITIALIZED: 'WASM_NOT_INITIALIZED',
  /** Key has wrong length for the algorithm */
  INVALID_KEY_LENGTH: 'INVALID_KEY_LENGTH',
  /** A key check failed, such as ML-KEM encoding or embedded hash validation. */
  INVALID_KEY: 'INVALID_KEY',
  /** Ciphertext has wrong length for the algorithm */
  INVALID_CIPHERTEXT_LENGTH: 'INVALID_CIPHERTEXT_LENGTH',
  /** Signature has wrong length for the algorithm */
  INVALID_SIGNATURE_LENGTH: 'INVALID_SIGNATURE_LENGTH',
  /** Seed has wrong length */
  INVALID_SEED_LENGTH: 'INVALID_SEED_LENGTH',
  /** Context exceeds 255 bytes. */
  INVALID_CONTEXT_LENGTH: 'INVALID_CONTEXT_LENGTH',
} as const;

/**
 * Type representing valid error codes.
 */
export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];
