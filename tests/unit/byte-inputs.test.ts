import { runInNewContext } from 'node:vm';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  init, ml_kem512, ml_kem768, ml_kem1024,
  ml_dsa44, ml_dsa65, ml_dsa87, slh_dsa_sha2_128f,
} from '../../src/index.js';

// Emulate a plain JavaScript caller passing the right element count but
// the wrong element type. wasm-bindgen would otherwise coerce these inputs.
const words = (length: number) => new Uint16Array(length) as unknown as Uint8Array;

describe('byte array inputs', () => {
  beforeAll(init);

  it('rejects inconsistent lengths before handing bytes to the bindings', async () => {
    const bytes = Object.defineProperty(new Uint8Array(63), 'length', { value: 64 });
    await expect(ml_kem768.keygen(bytes)).rejects.toThrow(TypeError);
    const context = Object.defineProperty(new Uint8Array(256), 'length', { value: 1 });
    const { secretKey } = await ml_dsa65.keygen();
    try {
      await expect(ml_dsa65.sign(secretKey, Uint8Array.of(1), context)).rejects.toThrow(TypeError);
    } finally {
      secretKey.fill(0);
    }
  });

  it('distinguishes detached inputs from an intentional empty message or context', async () => {
    const detached = Uint8Array.of(7);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    const empty = new Uint8Array(0);
    const { publicKey, secretKey } = await ml_dsa44.keygen();
    try {
      const sig = await ml_dsa44.sign(secretKey, empty, empty);
      expect(await ml_dsa44.verify(publicKey, empty, sig, empty)).toBe(true);
      await expect(ml_dsa44.sign(secretKey, detached)).rejects.toThrow(TypeError);
      await expect(ml_dsa44.verify(publicKey, empty, sig, detached)).rejects.toThrow(TypeError);
    } finally {
      secretKey.fill(0);
    }
  });

  it('accepts foreign-realm Uint8Arrays, Node Buffers and nonzero offsets', async () => {
    const OtherBytes = runInNewContext('Uint8Array') as Uint8ArrayConstructor;
    const seed = new OtherBytes(66).subarray(1, 65);
    expect(seed).not.toBeInstanceOf(Uint8Array);
    const { publicKey, secretKey } = await ml_kem512.keygen(seed);
    const { ciphertext, sharedSecret } = await ml_kem512.encapsulate(
      new OtherBytes(publicKey), Buffer.alloc(32),
    );
    expect(await ml_kem512.decapsulate(Buffer.from(secretKey), new OtherBytes(ciphertext)))
      .toEqual(sharedSecret);

    const { publicKey: pk, secretKey: sk } = await ml_dsa44.keygen(Buffer.alloc(32));
    const msg = new OtherBytes([1, 2, 3]);
    const ctx = new OtherBytes([4]);
    const sig = await ml_dsa44.sign(new OtherBytes(sk), msg, ctx);
    expect(await ml_dsa44.verify(new OtherBytes(pk), msg, new OtherBytes(sig), ctx)).toBe(true);
  });

  it('rejects array-like values and typed arrays disguised as Uint8Array', async () => {
    const disguised = new Uint16Array(64);
    Object.defineProperty(disguised, Symbol.toStringTag, { value: 'Uint8Array' });
    Object.setPrototypeOf(disguised, Uint8Array.prototype);
    for (const value of [
      null, 'x'.repeat(64), Array(64).fill(0), { length: 64 }, new ArrayBuffer(64),
      new DataView(new ArrayBuffer(64)), new Uint8ClampedArray(64), new Int8Array(64), disguised,
    ]) {
      await expect(ml_kem512.keygen(value as Uint8Array)).rejects.toThrow(TypeError);
    }
  });

  for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
    it(`${kem.params.name} checks seeds, keys and ciphertext before conversion`, async () => {
      const { publicKey, secretKey } = await kem.keygen();
      const ct = new Uint8Array(kem.params.ciphertextBytes);
      await expect(kem.keygen(words(64))).rejects.toThrow(TypeError);
      await expect(kem.encapsulate(words(publicKey.length))).rejects.toThrow(TypeError);
      await expect(kem.encapsulate(publicKey, words(32))).rejects.toThrow(TypeError);
      await expect(kem.decapsulate(words(secretKey.length), ct)).rejects.toThrow(TypeError);
      await expect(kem.decapsulate(secretKey, words(ct.length))).rejects.toThrow(TypeError);
    });
  }

  for (const alg of [ml_dsa44, ml_dsa65, ml_dsa87, slh_dsa_sha2_128f]) {
    it(`${alg.params.name} checks seeds, keys, messages, contexts and signatures`, async () => {
      const { publicKey, secretKey } = await alg.keygen();
      const msg = Uint8Array.of(1);
      const sig = new Uint8Array(alg.params.signatureBytes);
      await expect(alg.keygen(words(alg === slh_dsa_sha2_128f ? 48 : 32))).rejects.toThrow(TypeError);
      await expect(alg.sign(words(secretKey.length), msg)).rejects.toThrow(TypeError);
      await expect(alg.sign(secretKey, words(1))).rejects.toThrow(TypeError);
      await expect(alg.sign(secretKey, msg, words(0))).rejects.toThrow(TypeError);
      await expect(alg.verify(words(publicKey.length), msg, sig)).rejects.toThrow(TypeError);
      await expect(alg.verify(publicKey, words(1), sig)).rejects.toThrow(TypeError);
      await expect(alg.verify(publicKey, msg, words(sig.length))).rejects.toThrow(TypeError);
      await expect(alg.verify(publicKey, msg, sig, words(0))).rejects.toThrow(TypeError);
    });
  }
});
