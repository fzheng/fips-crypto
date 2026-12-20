import { ErrorCodes, FipsCryptoError } from './types.js';

// Read the intrinsic typed-array tag, ignoring any own Symbol.toStringTag.
// This accepts genuine Uint8Arrays from other realms as well as Node Buffers.
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);

/** Require byte arrays at JS boundaries before wasm-bindgen can coerce values. */
export function checkBytes(value: Uint8Array): void {
  if (!ArrayBuffer.isView(value) ||
      Reflect.get(typedArrayPrototype, Symbol.toStringTag, value) !== 'Uint8Array' ||
      Reflect.get(typedArrayPrototype, 'length', value) !== value.length) {
    throw new TypeError('Expected a Uint8Array');
  }
  // Detached and out-of-bounds views also report zero length. Validate the
  // view before an empty message or context could be passed to the bindings.
  if (value.length === 0) Uint8Array.prototype.values.call(value);
}

export function checkSeed(
  seed: Uint8Array | undefined,
  size: number,
  operation: 'keygen' | 'encapsulation' = 'keygen',
): void {
  if (seed === undefined) return;
  checkBytes(seed);
  if (seed.length !== size) {
    throw new FipsCryptoError(
      `Invalid seed length for ${operation}: expected ${size}, got ${seed.length}`,
      ErrorCodes.INVALID_SEED_LENGTH
    );
  }
}

/** The signature APIs allow contexts of up to 255 bytes. */
export function checkContext(context?: Uint8Array): void {
  if (context === undefined) return;
  checkBytes(context);
  if (context.length > 255) {
    throw new FipsCryptoError(
      `Context must be at most 255 bytes, got ${context.length}`,
      ErrorCodes.INVALID_CONTEXT_LENGTH
    );
  }
}
