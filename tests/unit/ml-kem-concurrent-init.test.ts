/**
 * Test concurrent initialization of each WASM module.
 *
 * Covers the `if (wasmInitPromise) return wasmInitPromise` branch
 * by calling initMlKem() twice while the first is still in flight.
 */

import { describe, expect, it, vi } from 'vitest';

// Mock the WASM module with a delayed import to ensure the concurrent path is hit
let resolveWasm: (value: unknown) => void;
const wasmPromise = new Promise((resolve) => { resolveWasm = resolve; });

vi.mock('../../pkg-node/fips_crypto_wasm.js', () => {
  return wasmPromise;
});

describe('concurrent init', () => {
  it('lets simultaneous callers await each module before the import resolves', async () => {
    const { initMlKem, initMlDsa, initSlhDsa } = await import('../../src/index.js');
    const calls = [initMlKem, initMlDsa, initSlhDsa].flatMap(start => [start(), start()]);
    resolveWasm({ default: () => {} });
    await expect(Promise.all(calls)).resolves.toEqual(Array(6).fill(undefined));
  });
});
