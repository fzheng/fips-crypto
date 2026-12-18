import { expect, it, vi } from 'vitest';
import { initMlKem, ml_kem512 } from '../../src/ml-kem.js';

const failure = new Error('Failed to generate random bytes');
vi.mock('../../pkg-node/fips_crypto_wasm.js', () => ({
  mlKem512Encapsulate() {
    throw failure;
  },
}));

it('preserves WASM failures unrelated to key validation', async () => {
  await initMlKem();
  const pk = new Uint8Array(ml_kem512.params.publicKeyBytes);
  await expect(ml_kem512.encapsulate(pk)).rejects.toBe(failure);
});
