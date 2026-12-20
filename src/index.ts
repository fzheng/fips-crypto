/**
 * @fileoverview fips-crypto - Post-Quantum Cryptography Library
 *
 * Rust/WebAssembly primitives for JavaScript and TypeScript. Match the
 * parameter set and encoding to the protocol used by both peers.
 *
 * ## Supported Algorithms
 *
 * ### FIPS 203: ML-KEM (Key Encapsulation)
 * - `ml_kem512` - Security Category 1
 * - `ml_kem768` - Security Category 3
 * - `ml_kem1024` - Security Category 5
 *
 * ### FIPS 204: ML-DSA (Digital Signatures)
 * - `ml_dsa44` - Security Category 2
 * - `ml_dsa65` - Security Category 3
 * - `ml_dsa87` - Security Category 5
 *
 * ### FIPS 205: SLH-DSA (Hash-Based Signatures)
 * - 12 parameter sets with SHA2/SHAKE and fast/small variants
 *
 * ## Quick Start
 *
 * ```typescript
 * import { init, ml_kem768 } from 'fips-crypto';
 *
 * // Initialize WASM (required once)
 * await init();
 *
 * // Generate keys
 * const { publicKey, secretKey } = await ml_kem768.keygen();
 *
 * // Encapsulate
 * const { ciphertext, sharedSecret } = await ml_kem768.encapsulate(publicKey);
 *
 * // Decapsulate
 * const recovered = await ml_kem768.decapsulate(secretKey, ciphertext);
 * ```
 *
 * ## Why Post-Quantum Cryptography?
 *
 * A sufficiently capable quantum computer running Shor's algorithm could
 * compromise RSA and ECC. These NIST-standardized algorithms
 * are designed to be secure against both classical and quantum attacks.
 *
 * ## Security Notes
 *
 * - This entry point targets FIPS 203, 204 and 205. The package has no FIPS 140 validation.
 * - Use a protocol implementation for TLS, hybrid key exchange and composite signatures.
 * - Only the full distribution includes experimental, v1 recovery and testing entry points.
 * - Use fresh randomness for every ML-KEM encapsulation. Pass only the public key.
 * - Rust keypair structs are zeroized on drop. JS copies remain caller-owned.
 * - ML-KEM implements implicit rejection for CCA security
 *
 * @author Feng Zheng
 * @license MIT
 * @see https://github.com/fzheng/fips-crypto
 * @see https://csrc.nist.gov/projects/post-quantum-cryptography
 *
 * @packageDocumentation
 */

import { initMlKem } from './ml-kem.js';
import { initMlDsa } from './ml-dsa.js';
import { initSlhDsa } from './slh-dsa.js';

// =============================================================================
// ML-KEM Exports (FIPS 203)
// =============================================================================

/**
 * ML-KEM algorithms and initialization.
 *
 * - `ml_kem512` - Smallest keys/ciphertext, Category 1 security
 * - `ml_kem768` - Category 3 security
 * - `ml_kem1024` - Highest security, Category 5
 * - `initMlKem()` - Initialize WASM module
 */
export { ml_kem512, ml_kem768, ml_kem1024, initMlKem } from './ml-kem.js';

// =============================================================================
// ML-DSA Exports (FIPS 204)
// =============================================================================

/**
 * ML-DSA algorithms for digital signatures.
 *
 * - `ml_dsa44` - Smallest keys/signatures, Category 2 security
 * - `ml_dsa65` - Category 3 security
 * - `ml_dsa87` - Highest security, Category 5
 * - `initMlDsa()` - Initialize WASM module
 */
export { ml_dsa44, ml_dsa65, ml_dsa87, initMlDsa } from './ml-dsa.js';

// =============================================================================
// SLH-DSA Exports (FIPS 205)
// =============================================================================

/**
 * SLH-DSA algorithms for hash-based signatures.
 *
 * SHA2 variants use SHA-256 family, SHAKE variants use SHAKE256.
 * 'f' suffix = fast signing, 's' suffix = small signatures.
 *
 * - `initSlhDsa()` - Initialize WASM module
 */
export {
  initSlhDsa,
  // SHA2 variants
  slh_dsa_sha2_128s,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256s,
  slh_dsa_sha2_256f,
  // SHAKE variants
  slh_dsa_shake_128s,
  slh_dsa_shake_128f,
  slh_dsa_shake_192s,
  slh_dsa_shake_192f,
  slh_dsa_shake_256s,
  slh_dsa_shake_256f,
} from './slh-dsa.js';

// =============================================================================
// Type Exports
// =============================================================================

/**
 * TypeScript type definitions.
 *
 * Import these types for full type safety:
 *
 * ```typescript
 * import type { MlKemKeyPair, MlKemEncapsulation } from 'fips-crypto';
 * ```
 */
export type {
  // Common
  KeyPair,
  // ML-KEM
  MlKemKeyPair,
  MlKemEncapsulation,
  MlKemParams,
  MlKemAlgorithm,
  // ML-DSA
  MlDsaKeyPair,
  MlDsaParams,
  MlDsaAlgorithm,
  // SLH-DSA
  SlhDsaKeyPair,
  SlhDsaParams,
  SlhDsaAlgorithm,
  SlhDsaHash,
  SlhDsaVariant,
  // Errors
  ErrorCode,
} from './types.js';

export { FipsCryptoError, ErrorCodes } from './types.js';

// =============================================================================
// Initialization
// =============================================================================

/**
 * Initialize the standard algorithms using the shared WASM module.
 *
 * Call this before operations imported from the package root. The separate
 * `fips-crypto/auto` entry point initializes on demand. Operations still return
 * promises after initialization and run on the calling thread.
 *
 * @returns Promise that resolves when initialization is complete
 * @throws {FipsCryptoError} If WASM fails to load
 *
 * @example
 * ```typescript
 * import { init, ml_kem768 } from 'fips-crypto';
 *
 * // Initialize once at application startup
 * await init();
 *
 * // Now you can use the algorithms
 * const keypair = await ml_kem768.keygen();
 * ```
 *
 * @remarks
 * - Safe to call multiple times (subsequent calls are no-ops)
 * - In Node.js, WASM is loaded from the filesystem
 * - In browsers, WASM is fetched and compiled
 */
export async function init(): Promise<void> {
  await Promise.all([initMlKem(), initMlDsa(), initSlhDsa()]);
}

// =============================================================================
// Constants
// =============================================================================

/**
 * Library version string.
 *
 * Matches the version in package.json.
 *
 * @example
 * ```typescript
 * import { VERSION } from 'fips-crypto';
 * console.log(`Using fips-crypto v${VERSION}`);
 * ```
 */
export const VERSION = '2.2.0';

