import { describe, expect, it } from 'vitest';
import { shrincs, p2mr, type ShrincsTree } from '../../src/bitcoin.js';
import * as standard from '../../src/index.js';
import * as auto from '../../src/auto.js';
import vectors from '../vectors/shrincs-vectors.json';

const msg = Uint8Array.of(1, 2, 3);
const bad = 'bytes' as unknown as Uint8Array;

describe('experimental Bitcoin entry point', () => {
  it('keeps draft algorithms out of the standard APIs', () => {
    for (const api of [standard, auto]) {
      expect(api).not.toHaveProperty('shrincs');
      expect(api).not.toHaveProperty('p2mr');
    }
    expect(p2mr.verifyCommitment).toBeTypeOf('function');
    expect(shrincs.params.draft).toBe('BIP 363 v0.2.0');
    expect(Object.isFrozen(shrincs.params)).toBe(true);
    expect(shrincs.params.statelessSignatureBudget).toBe(2 ** 40);
  });

  it('generates fresh default keys and uses randomized stateless signing', async () => {
    const [first, second] = await Promise.all([shrincs.keygen(), shrincs.keygen()]);
    expect(first.publicKey).toHaveLength(48);
    expect(first.secretKey).toHaveLength(82);
    expect(first.publicKey).not.toEqual(second.publicKey);
    expect(first.secretKey.subarray(64, 66)).toEqual(Uint8Array.of(0, 255));
    const a = await shrincs.sign(first.secretKey, msg);
    const b = await shrincs.sign(first.secretKey, msg);
    expect(a[0]).toBe(255);
    expect(a).toHaveLength(5777);
    expect(a.subarray(1, 17)).not.toEqual(b.subarray(1, 17));
    expect(await shrincs.verify(first.publicKey, msg, a)).toBe(true);
    expect(await shrincs.verify(second.publicKey, msg, a)).toBe(false);
    expect(await shrincs.verify(first.publicKey, msg, b)).toBe(true);
  }, 30000);

  it('snapshots mutable Node Buffers before loading WASM', async () => {
    const v = vectors[0];
    const seed = Buffer.from(v.seed, 'hex');
    const result = shrincs.keygen(seed, { shape: 'UXMSS', depth: 3 });
    seed.fill(0);
    const { secretKey } = await result;
    expect(Buffer.from(secretKey).toString('hex')).toBe(v.secretKey);
    const pk = Buffer.from(v.publicKey, 'hex');
    const ctx = Buffer.from(v.context, 'hex');
    const data = Buffer.from(v.message, 'hex');
    const signing = shrincs.sign(secretKey, data, ctx, pk.subarray(0, 16));
    secretKey.fill(0);
    data.fill(0);
    const sig = await signing;
    const checking = shrincs.verify(pk, Buffer.from(v.message, 'hex'), sig, ctx);
    pk.fill(0);
    sig.fill(0);
    ctx.fill(0);
    expect(await checking).toBe(true);
  }, 30000);

  it('rejects invalid seeds, trees, keys, contexts and OptRand', async () => {
    const sk = new Uint8Array(82);
    await expect(shrincs.keygen(new Uint8Array(47))).rejects.toMatchObject({ code: 'INVALID_SEED_LENGTH' });
    for (const [shape, depth] of [['UXMSS', 256], ['UXMSS', 0], ['BXMSS', 11], ['BXMSS', 1.5], ['x', 3]]) {
      await expect(shrincs.keygen(undefined, { shape, depth } as ShrincsTree)).rejects.toThrow(RangeError);
    }
    await expect(shrincs.sign(msg, msg)).rejects.toMatchObject({ code: 'INVALID_KEY_LENGTH' });
    await expect(shrincs.sign(sk, msg, new Uint8Array(256))).rejects.toMatchObject({ code: 'INVALID_CONTEXT_LENGTH' });
    await expect(shrincs.sign(sk, msg, msg, msg)).rejects.toThrow(RangeError);
    await expect(shrincs.sign(sk, msg, msg, bad)).rejects.toThrow(TypeError);
    await expect(shrincs.keygen(bad)).rejects.toThrow(TypeError);
    await expect(shrincs.verify(sk, bad, msg)).rejects.toThrow(TypeError);
  });

  it('recomputes both roots and bounds imported key work', async () => {
    for (const [offset, value] of [[48, 0], [66, 0], [64, 2], [65, 0], [65, 4]]) {
      const corrupted = Buffer.from(vectors[0].secretKey, 'hex');
      corrupted[offset] = value;
      await expect(shrincs.sign(corrupted, msg)).rejects.toMatchObject({ code: 'INVALID_KEY' });
    }
    const oversized = Buffer.from(vectors[0].secretKey, 'hex');
    oversized.set([1, 32], 64);
    await expect(shrincs.sign(oversized, msg)).rejects.toMatchObject({ code: 'INVALID_KEY' });
  }, 30000);

  it('fails closed on malformed verifier inputs and excess leaf index bits', async () => {
    const v = vectors.find(item => item.counter === 0)!;
    const pk = Buffer.from(v.publicKey, 'hex');
    const sig = Buffer.from(v.signature, 'hex');
    const empty = new Uint8Array();
    expect(await shrincs.verify(empty, empty, sig)).toBe(false);
    expect(await shrincs.verify(pk, empty, sig, new Uint8Array(256))).toBe(false);
    expect(await shrincs.verify(pk, empty, empty)).toBe(false);
    expect(await shrincs.verify(pk, empty, new Uint8Array(5778))).toBe(false);
    expect(await shrincs.verify(pk, empty, sig)).toBe(true);
    sig[17] |= 0x80;
    expect(await shrincs.verify(pk, empty, sig)).toBe(false);
  });
});
