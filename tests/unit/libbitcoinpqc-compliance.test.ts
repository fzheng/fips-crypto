import { beforeAll, describe, expect, it } from 'vitest';
import { init, ml_dsa44, slh_dsa_sha2_128s } from '../../src/index.js';
import fixtures from '../vectors/libbitcoinpqc-vectors.json';

// libbitcoinpqc signs deterministically. We check its signatures in pure mode
// with an empty context, while our signing API uses fresh randomness.
describe('libbitcoinpqc golden vectors', () => {
  beforeAll(init);

  for (const alg of [ml_dsa44, slh_dsa_sha2_128s]) {
    const name = alg.params.name;
    const vector = fixtures.vectors.find(v => v.variant === name);
    if (!vector) throw new Error(`Missing libbitcoinpqc vector for ${name}`);
    const pk = Buffer.from(vector.publicKey, 'hex');
    const message = Buffer.from(vector.message, 'hex');
    const signature = Buffer.from(vector.signature, 'hex');

    it(`${name} derives the same public key`, async () => {
      const { publicKey } = await alg.keygen(Buffer.from(vector.seed, 'hex'));
      expect(pk.equals(publicKey)).toBe(true);
    });

    it(`${name} verifies an external signature only with the expected context`, async () => {
      expect(await alg.verify(pk, message, signature)).toBe(true);
      expect(await alg.verify(pk, message, signature, Uint8Array.of(1))).toBe(false);
    });

    it(`${name} rejects a modified external signature`, async () => {
      const corrupted = new Uint8Array(signature);
      corrupted[0] ^= 1;
      expect(await alg.verify(pk, message, corrupted)).toBe(false);
    });
  }
});
