import { ErrorCodes, FipsCryptoError } from './types.js';

/** Lazy loading for the standalone Bitcoin and key recovery entry points. */
export async function loadWasm() {
  try {
    return await import('../pkg/fips_crypto_wasm.js');
  } catch {
    throw new FipsCryptoError('Failed to load WASM module', ErrorCodes.WASM_NOT_INITIALIZED);
  }
}
