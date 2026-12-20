import * as noble from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import * as auto from '../../src/auto.js';
import * as core from '../../src/index.js';
import * as family from '../../src/ml-kem.js';
import { encapsulateDeterministicForTests } from '../../src/testing.js';

describe('test-only ML-KEM encapsulation', () => {
  it('stays separate from the standard entry points', () => {
    for (const entry of [core, family, auto]) {
      expect(entry).not.toHaveProperty('encapsulateDeterministicForTests');
    }
  });

  for (const id of ['ml_kem512', 'ml_kem768', 'ml_kem1024'] as const) {
    const { name, publicKeyBytes } = auto[id].params;

    it(`${name} snapshots test inputs and agrees with Noble and the 2.x overloads`, async () => {
      const { publicKey, secretKey } = noble[id].keygen(Uint8Array.from({ length: 64 }, (_, i) => i));
      const seed = Uint8Array.from({ length: 32 }, (_, i) => 64 + i);
      const { cipherText, sharedSecret } = noble[id].encapsulate(publicKey, seed);
      const expected = { ciphertext: cipherText, sharedSecret };

      // No init() call. Both offset views may be reused immediately, even on first load.
      const keyView = Buffer.alloc(publicKeyBytes + 2).subarray(1, -1);
      const seedView = Buffer.alloc(36).subarray(2, -2);
      keyView.set(publicKey);
      seedView.set(seed);
      const pending = encapsulateDeterministicForTests(name, keyView, seedView);
      keyView.fill(0xff);
      seedView.fill(0);
      await expect(pending).resolves.toEqual(expected);
      await expect(family[id].decapsulate(secretKey, cipherText)).resolves.toEqual(sharedSecret);
      await expect(core[id].encapsulate(publicKey, seed)).resolves.toEqual(expected);
      await expect(auto[id].encapsulate(publicKey, seed)).resolves.toEqual(expected);
    });

    it(`${name} leaves unseeded calls randomized, including explicit undefined`, async () => {
      const { publicKey } = await auto[id].keygen();
      const first = await auto[id].encapsulate(publicKey);
      const next = await auto[id].encapsulate(publicKey, undefined);
      expect(next.sharedSecret).not.toEqual(first.sharedSecret);
      expect(next.ciphertext).not.toEqual(first.ciphertext);
    });

    it(`${name} preserves key size and encoding checks`, async () => {
      const seed = new Uint8Array(32);
      const key = new Uint8Array(publicKeyBytes).fill(0xff);
      await expect(encapsulateDeterministicForTests(name, key.subarray(1), seed))
        .rejects.toMatchObject({ code: 'INVALID_KEY_LENGTH' });
      await expect(encapsulateDeterministicForTests(name, key, seed))
        .rejects.toMatchObject({ code: 'INVALID_KEY' });
    });
  }

  it('rejects missing or non-byte seeds without falling back to random encapsulation', async () => {
    const key = new Uint8Array(800);
    // @ts-expect-error JavaScript callers can omit a required parameter.
    await expect(encapsulateDeterministicForTests('ML-KEM-512', key)).rejects.toThrow(TypeError);
    for (const invalid of [undefined, null, 0, [], new Uint16Array(32), new ArrayBuffer(32)]) {
      // @ts-expect-error Check runtime handling of untyped input.
      await expect(encapsulateDeterministicForTests('ML-KEM-512', key, invalid))
        .rejects.toThrow(TypeError);
    }
    for (const size of [0, 31, 33, 64]) {
      await expect(encapsulateDeterministicForTests('ML-KEM-512', key, new Uint8Array(size)))
        .rejects.toMatchObject({ code: 'INVALID_SEED_LENGTH' });
    }
  });

  it('accepts only literal ML-KEM parameter names', async () => {
    for (const name of ['ML-DSA-65', 'ml_kem512', '__proto__', 'constructor', null, ['ML-KEM-512']]) {
      // @ts-expect-error Check runtime handling of unsupported names.
      await expect(encapsulateDeterministicForTests(name, new Uint8Array(800), new Uint8Array(32)))
        .rejects.toThrow(RangeError);
    }
  });
});
