import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { ml_kem512, ml_kem768, ml_kem1024, ml_dsa44, ml_dsa65, ml_dsa87 } from '../../src/auto.js';
import { recoverV1KeyPair, type LegacyAlgorithm } from '../../src/legacy.js';

// SHA-256 of encoded keys for the sequential seed from the original 1.0.0
// derivation, captured before changing either Rust keygen routine.
const cases = [
  [ml_kem512, '5c280d767365c28e4cf8b4546c4d2de98b39a88f7a7db73768df86b04b2f7ade',
    '65260c6192484930d28842240c2f0cae274ff90b9728e49ae485273748256d73'],
  [ml_kem768, '32992ebf18a03bc8efb6dc12782f0ec788dda3599580f5ffc8a52f761c7fbe5a',
    'e5d4889e39eb5d8746b348d00571a9ed38997ac789e10092962a102436bebdd3'],
  [ml_kem1024, '24ed6cde38849be6ef02d0fb2e2fc4d259c3b52053c88c24a30f6873673e42c1',
    '0d1fb5b954af9741e034a14893d5c421a8b350c596c1e2447f6eaae24db532c3'],
  [ml_dsa44, 'f06b36d0980b0702791fd8897fbc5d35aa483da4dfdd0da1fb68c9a96d1dff0e',
    '8bdc86dadc046adbb140b590da917cd66317570bf1c69bfc0166cfbccb0cfe39'],
  [ml_dsa87, 'ce48b84a754ad5ef91ca5652778d36bdd05a912e56afe12d8a8a701ff2d25deb',
    '5aa75ae98205d2f9d1185be01fc6f6edb3a2edb8bb0a1b48097dfdba30ee5121'],
] as const;
const digest = (v: Uint8Array) => createHash('sha256').update(v).digest('hex');
const sequence = (size: number) => Uint8Array.from({ length: size }, (_, i) => i);

describe('1.0.0 seed-only backup recovery', () => {
  for (const [impl, pkHash, skHash] of cases) {
    const name = impl.params.name as LegacyAlgorithm;
    it(`restores ${name} and supports the old expanded keys`, async () => {
      const seed = sequence('encapsulate' in impl ? 64 : 32);
      const { publicKey, secretKey } = await recoverV1KeyPair(name, seed);
      expect(digest(publicKey)).toBe(pkHash);
      expect(digest(secretKey)).toBe(skHash);
      expect(digest((await impl.keygen(seed)).publicKey)).not.toBe(pkHash);
      if ('encapsulate' in impl) {
        const { ciphertext, sharedSecret } = await impl.encapsulate(publicKey);
        expect(await impl.decapsulate(secretKey, ciphertext)).toEqual(sharedSecret);
      } else {
        const message = Uint8Array.of(0xff);
        const sig = await impl.sign(secretKey, message);
        expect(await impl.verify(publicKey, message, sig)).toBe(true);
      }
    });
  }

  it('leaves ML-DSA-65 deterministic key generation unchanged', async () => {
    const { publicKey, secretKey } = await ml_dsa65.keygen(sequence(32));
    expect(digest(publicKey)).toBe('d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9');
    expect(digest(secretKey)).toBe('9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063');
  });

  it('requires an affected algorithm and the exact original seed size', async () => {
    for (const name of ['ML-DSA-65', '__proto__', null]) {
      await expect(recoverV1KeyPair(name as LegacyAlgorithm, sequence(32))).rejects.toThrow(RangeError);
    }
    await expect(recoverV1KeyPair('ML-DSA-87', sequence(64))).rejects.toMatchObject({ code: 'INVALID_SEED_LENGTH' });
    await expect(recoverV1KeyPair('ML-KEM-768', sequence(32))).rejects.toMatchObject({ code: 'INVALID_SEED_LENGTH' });
    await expect(recoverV1KeyPair('ML-DSA-44', undefined as unknown as Uint8Array)).rejects.toThrow(TypeError);
  });
});
