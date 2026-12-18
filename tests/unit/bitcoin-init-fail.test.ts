import { expect, it, vi } from 'vitest';
import { shrincs } from '../../src/bitcoin.js';

vi.mock('../../pkg-node/fips_crypto_wasm.js', () => {
  throw new Error('WASM missing');
});

it('reports a WASM loading failure independently of invalid keys', async () => {
  await expect(shrincs.sign(new Uint8Array(82), new Uint8Array()))
    .rejects.toMatchObject({ code: 'WASM_NOT_INITIALIZED' });
});
