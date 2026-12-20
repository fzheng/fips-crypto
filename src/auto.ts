/**
 * Auto-initializing entry point for fips-crypto.
 *
 * Import from `fips-crypto/auto` to skip the manual `init()` call.
 * Reading `.params` requires no WASM. Operations snapshot byte arguments
 * before waiting for the first call to load WASM. Methods always return
 * promises, but the cryptographic work runs on the calling thread.
 *
 * @example
 * ```typescript
 * import { ml_kem768 } from 'fips-crypto/auto';
 *
 * // No init() needed — WASM loads automatically on first call
 * const { publicKey, secretKey } = await ml_kem768.keygen();
 * ```
 *
 * @packageDocumentation
 */

import { checkBytes } from './bytes.js';
import * as standard from './index.js';
import type { MlKemAlgorithm, MlDsaAlgorithm, SlhDsaAlgorithm } from './types.js';

let initPromise: Promise<void> | null = null;

function ensureInit(): Promise<void> {
  initPromise ??= standard.init().catch(error => {
    initPromise = null;
    throw error;
  });
  return initPromise;
}

// Snapshot all byte arguments before yielding, even with a warm module. A
// caller may reuse or clear a Buffer immediately after starting the operation.
function auto<Args extends (Uint8Array | undefined)[], R>(
  operation: (...args: Args) => Promise<R>,
): (...args: Args) => Promise<R> {
  return async (...args) => {
    const copies: (Uint8Array | undefined)[] = [];
    try {
      for (const arg of args) {
        if (arg !== undefined) checkBytes(arg);
        copies.push(arg === undefined ? undefined : new Uint8Array(arg));
      }
      await ensureInit();
      // Every element retains its position and byte type, including optional arguments.
      return await operation(...copies as Args);
    } finally {
      for (const copy of copies) copy?.fill(0);
    }
  };
}

// Static references let bundlers discard unused parameter sets. Copy the
// metadata so changes to one entry point never mutate the other's params.
function wrapKem(alg: MlKemAlgorithm): MlKemAlgorithm {
  return {
    params: { ...alg.params },
    keygen: auto(alg.keygen),
    encapsulate: auto(alg.encapsulate),
    decapsulate: auto(alg.decapsulate),
  };
}

function wrapDsa(alg: MlDsaAlgorithm): MlDsaAlgorithm;
function wrapDsa(alg: SlhDsaAlgorithm): SlhDsaAlgorithm;
function wrapDsa(alg: MlDsaAlgorithm | SlhDsaAlgorithm) {
  return {
    params: { ...alg.params },
    keygen: auto(alg.keygen),
    sign: auto(alg.sign),
    verify: auto(alg.verify),
  };
}

/** ML-KEM-512 with auto-initialization */
export const ml_kem512 = /* @__PURE__ */ wrapKem(standard.ml_kem512);

/** ML-KEM-768 with auto-initialization */
export const ml_kem768 = /* @__PURE__ */ wrapKem(standard.ml_kem768);

/** ML-KEM-1024 with auto-initialization */
export const ml_kem1024 = /* @__PURE__ */ wrapKem(standard.ml_kem1024);

/** ML-DSA-44 with auto-initialization */
export const ml_dsa44 = /* @__PURE__ */ wrapDsa(standard.ml_dsa44);

/** ML-DSA-65 with auto-initialization */
export const ml_dsa65 = /* @__PURE__ */ wrapDsa(standard.ml_dsa65);

/** ML-DSA-87 with auto-initialization */
export const ml_dsa87 = /* @__PURE__ */ wrapDsa(standard.ml_dsa87);

// SLH-DSA SHA2 variants
/** SLH-DSA-SHA2-128s with auto-initialization */
export const slh_dsa_sha2_128s = /* @__PURE__ */ wrapDsa(standard.slh_dsa_sha2_128s);
/** SLH-DSA-SHA2-128f with auto-initialization */
export const slh_dsa_sha2_128f = /* @__PURE__ */ wrapDsa(standard.slh_dsa_sha2_128f);
/** SLH-DSA-SHA2-192s with auto-initialization */
export const slh_dsa_sha2_192s = /* @__PURE__ */ wrapDsa(standard.slh_dsa_sha2_192s);
/** SLH-DSA-SHA2-192f with auto-initialization */
export const slh_dsa_sha2_192f = /* @__PURE__ */ wrapDsa(standard.slh_dsa_sha2_192f);
/** SLH-DSA-SHA2-256s with auto-initialization */
export const slh_dsa_sha2_256s = /* @__PURE__ */ wrapDsa(standard.slh_dsa_sha2_256s);
/** SLH-DSA-SHA2-256f with auto-initialization */
export const slh_dsa_sha2_256f = /* @__PURE__ */ wrapDsa(standard.slh_dsa_sha2_256f);

// SLH-DSA SHAKE variants
/** SLH-DSA-SHAKE-128s with auto-initialization */
export const slh_dsa_shake_128s = /* @__PURE__ */ wrapDsa(standard.slh_dsa_shake_128s);
/** SLH-DSA-SHAKE-128f with auto-initialization */
export const slh_dsa_shake_128f = /* @__PURE__ */ wrapDsa(standard.slh_dsa_shake_128f);
/** SLH-DSA-SHAKE-192s with auto-initialization */
export const slh_dsa_shake_192s = /* @__PURE__ */ wrapDsa(standard.slh_dsa_shake_192s);
/** SLH-DSA-SHAKE-192f with auto-initialization */
export const slh_dsa_shake_192f = /* @__PURE__ */ wrapDsa(standard.slh_dsa_shake_192f);
/** SLH-DSA-SHAKE-256s with auto-initialization */
export const slh_dsa_shake_256s = /* @__PURE__ */ wrapDsa(standard.slh_dsa_shake_256s);
/** SLH-DSA-SHAKE-256f with auto-initialization */
export const slh_dsa_shake_256f = /* @__PURE__ */ wrapDsa(standard.slh_dsa_shake_256f);
