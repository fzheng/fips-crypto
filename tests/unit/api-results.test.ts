import { timingSafeEqual } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import * as auto from '../../src/auto.js';
import * as core from '../../src/index.js';

async function expectCode(result: Promise<unknown>, code: core.ErrorCode) {
  await expect(result).rejects.toBeInstanceOf(core.FipsCryptoError);
  await expect(result).rejects.toMatchObject({ code });
}

// Both entry points stay asynchronous after initialization. Pass raw bytes
// between them to check what a caller can distinguish via the public API.
beforeAll(core.init);

for (const [mode, api, peer] of [
  ['explicit', core, auto],
  ['auto', auto, core],
] as const) {
  describe(`${mode} API results`, () => {
    for (const name of ['ml_dsa65', 'slh_dsa_sha2_128f'] as const) {
      it(`${name} resolves mismatches to false and rejects invalid lengths`, async () => {
        const message = Uint8Array.of(1);
        const context = Uint8Array.of(2);
        const { publicKey, secretKey } = await peer[name].keygen();
        const signing = peer[name].sign(secretKey, message, context);
        expect(signing).toBeInstanceOf(Promise);
        const signature = await signing;
        const { verify } = api[name];
        await expect(verify(publicKey, message, signature, context)).resolves.toBe(true);
        await expect(verify(publicKey, message, signature)).resolves.toBe(false);
        await expectCode(verify(publicKey.subarray(1), message, signature, context), 'INVALID_KEY_LENGTH');
        await expectCode(verify(publicKey, message, signature.subarray(1), context), 'INVALID_SIGNATURE_LENGTH');
        await expectCode(verify(publicKey, message, signature, new Uint8Array(256)), 'INVALID_CONTEXT_LENGTH');
      });
    }

    it('ML-KEM-768 distinguishes implicit rejection from invalid input errors', async () => {
      const kem = api.ml_kem768;
      const keys = kem.keygen();
      expect(keys).toBeInstanceOf(Promise);
      const { publicKey, secretKey } = await keys;
      const sending = peer.ml_kem768.encapsulate(publicKey);
      expect(sending).toBeInstanceOf(Promise);
      const { ciphertext, sharedSecret } = await sending;
      const recovered = await kem.decapsulate(secretKey, ciphertext);
      expect(timingSafeEqual(recovered, sharedSecret)).toBe(true);
      ciphertext[0] ^= 1;
      const altered = await kem.decapsulate(secretKey, ciphertext);
      expect(altered.byteLength).toBe(32);
      expect(timingSafeEqual(altered, sharedSecret)).toBe(false);
      await expectCode(kem.decapsulate(secretKey, ciphertext.subarray(1)), 'INVALID_CIPHERTEXT_LENGTH');
      await expectCode(kem.encapsulate(publicKey, new Uint8Array(31)), 'INVALID_SEED_LENGTH');
      publicKey.fill(0xff);
      await expectCode(kem.encapsulate(publicKey), 'INVALID_KEY');
    });
  });
}
