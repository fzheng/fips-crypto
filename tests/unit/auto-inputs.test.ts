import { describe, it, expect, vi } from 'vitest';
import * as core from '../../src/index.js';
import { ml_kem768, ml_dsa65, slh_dsa_sha2_128f } from '../../src/auto.js';

describe('auto initialization input lifetime', () => {
  it('shares in-flight initialization, then allows retry after a failure', async () => {
    const init = vi.spyOn(core, 'init').mockRejectedValueOnce(new Error('Unavailable'));
    try {
      const calls = [ml_kem768.keygen(), ml_dsa65.keygen()];
      await Promise.all(calls.map(call => expect(call).rejects.toThrow('Unavailable')));
      expect(init).toHaveBeenCalledTimes(1);
      await ml_kem768.keygen();
      expect(init).toHaveBeenCalledTimes(2);
    } finally {
      init.mockRestore();
    }
  });

  it('snapshots KEM seeds, keys and ciphertext, including offset Buffer views', async () => {
    const seed = Buffer.alloc(72, 7).subarray(4, 68);
    const pending = ml_kem768.keygen(seed);
    seed.fill(0);
    const { publicKey, secretKey } = await pending;
    expect(publicKey).toEqual((await ml_kem768.keygen(Buffer.alloc(64, 7))).publicKey);
    const coins = Buffer.alloc(32, 9);
    const expected = await ml_kem768.encapsulate(publicKey, coins);
    const sending = ml_kem768.encapsulate(publicKey, coins);
    publicKey.fill(0);
    coins.fill(0);
    const { ciphertext } = await sending;
    expect(ciphertext).toEqual(expected.ciphertext);
    const receiving = ml_kem768.decapsulate(secretKey, ciphertext);
    secretKey.fill(0);
    ciphertext.fill(0);
    expect(await receiving).toEqual(expected.sharedSecret);
  });

  for (const alg of [ml_dsa65, slh_dsa_sha2_128f]) {
    it(`snapshots ${alg.params.name} signing and verification inputs`, async () => {
      const { secretKey, publicKey } = await alg.keygen();
      const message = Buffer.from([1, 2]);
      const ctx = Buffer.from([3]);
      const signing = alg.sign(secretKey, message, ctx);
      secretKey.fill(0);
      message.fill(0);
      ctx.fill(0);
      const sig = await signing;
      message.set([1, 2]);
      ctx.set([3]);
      const verifying = alg.verify(publicKey, message, sig, ctx);
      message.fill(0);
      ctx.fill(0);
      publicKey.fill(0);
      sig.fill(0);
      expect(await verifying).toBe(true);
    });
  }

  it('rejects byte coercion and leaves caller-owned bytes untouched', async () => {
    const words = new Uint16Array(64) as unknown as Uint8Array;
    await expect(ml_kem768.keygen(words)).rejects.toThrow(TypeError);
    const seed = Buffer.alloc(64, 1);
    await ml_kem768.keygen(seed);
    expect(seed.every(x => x === 1)).toBe(true);
    await expect(ml_dsa65.sign(seed, words)).rejects.toThrow(TypeError);
    expect(seed.every(x => x === 1)).toBe(true);
  });

  it('preserves an explicitly undefined seed as a request for fresh randomness', async () => {
    const first = await ml_kem768.keygen(undefined);
    const second = await ml_kem768.keygen(undefined);
    expect(first.publicKey).not.toEqual(second.publicKey);
  });
});
