import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { p2mr } from '../../src/p2mr.js';

const hex = (value: string) => new Uint8Array(Buffer.from(value, 'hex'));

// Selected BIP 360 construction vectors. No transaction or Script VM is involved.
// https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360/ref-impl/common/tests/data/p2mr_construction.json
describe('P2MR draft v0.13.0 commitments', () => {
  const singleScript = hex('20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac');
  const singleRoot = hex('c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b');

  it('p2mr_single_leaf_script_tree has a one-byte control block', async () => {
    const root = await p2mr.leafHash(singleScript);
    expect(root).toEqual(singleRoot);
    const output = p2mr.scriptPubKey(root);
    expect(output).toEqual(hex('5220c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b'));
    const proof = p2mr.controlBlock();
    expect(proof).toEqual(hex('c1'));
    expect(await p2mr.verifyCommitment(output, singleScript, proof)).toBe(true);
  });

  it('p2mr_different_version_leaves commits to both versions and sorts by hash', async () => {
    const left = hex('20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac');
    const right = hex('06424950333431');
    const first = await p2mr.leafHash(left);
    const second = await p2mr.leafHash(right, 0xfa);
    expect(first).toEqual(hex('8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7'));
    expect(second).toEqual(hex('f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a'));
    const root = await p2mr.branchHash(first, second);
    expect(root).toEqual(hex('6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef'));
    expect(await p2mr.branchHash(second, first)).toEqual(root);
    const proof = p2mr.controlBlock([first], 0xfa);
    expect(proof).toEqual(hex('fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7'));
    const output = p2mr.scriptPubKey(root);
    expect(await p2mr.verifyCommitment(output, left, p2mr.controlBlock([second]))).toBe(true);
    expect(await p2mr.verifyCommitment(output, right, proof)).toBe(true);
    expect(await p2mr.verifyCommitment(output, right, p2mr.controlBlock([first]))).toBe(false);
  });

  it('p2mr_three_leaf_complex folds siblings from the leaf toward the root', async () => {
    const script = hex('202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac');
    const sibling = hex('9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf6');
    const uncle = hex('2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817');
    const output = hex('5220ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2');
    const proof = p2mr.controlBlock([sibling, uncle]);
    expect(proof).toEqual(Uint8Array.of(0xc1, ...sibling, ...uncle));
    expect(await p2mr.verifyCommitment(output, script, proof)).toBe(true);
    expect(await p2mr.verifyCommitment(output, script, p2mr.controlBlock([uncle, sibling]))).toBe(false);
    proof[1] ^= 1;
    expect(await p2mr.verifyCommitment(output, script, proof)).toBe(false);
  });

  it('encodes an empty script with a zero CompactSize length', async () => {
    expect(await p2mr.leafHash(new Uint8Array())).toEqual(
      hex('83d956a5b36109f8f667aa9b366e8479942e32396455b5f43b6df917768e4d45')
    );
  });

  it.each([
    [252, 'fc'],
    [253, 'fdfd00'],
    [65535, 'fdffff'],
    [65536, 'fe00000100'],
  ] as const)('encodes a %i-byte script with CompactSize', async (length, prefix) => {
    const script = new Uint8Array(length).fill(0x51);
    const tag = createHash('sha256').update('TapLeaf').digest();
    const expected = createHash('sha256').update(tag).update(tag)
      .update(hex('c0' + prefix)).update(script).digest();
    expect(await p2mr.leafHash(script)).toEqual(new Uint8Array(expected));
  });

  it('accepts equal siblings up to depth 128 and rejects depth 129', async () => {
    const path: Uint8Array[] = [];
    let root: Uint8Array = singleRoot;
    for (let i = 0; i < 128; i++) {
      path.push(root);
      root = await p2mr.branchHash(root, root);
    }
    const output = p2mr.scriptPubKey(root);
    const block = p2mr.controlBlock(path);
    expect(block.length).toBe(4097);
    expect(await p2mr.verifyCommitment(output, singleScript, block)).toBe(true);
    expect(() => p2mr.controlBlock([...path, root])).toThrow(RangeError);
    expect(await p2mr.verifyCommitment(output, singleScript, Uint8Array.of(...block, ...root))).toBe(false);
  });

  it('rejects a wrong script, invalid witness programs and malformed proofs', async () => {
    const output = p2mr.scriptPubKey(singleRoot);
    const proof = p2mr.controlBlock();
    expect(await p2mr.verifyCommitment(output, hex('51'), proof)).toBe(false);
    for (const block of ['', 'c0', 'c100', '50', 'c3']) {
      expect(await p2mr.verifyCommitment(output, singleScript, hex(block))).toBe(false);
    }
    for (const invalid of [singleRoot, Uint8Array.of(0x51, 32, ...singleRoot),
      Uint8Array.of(0x52, 31, ...singleRoot), new Uint8Array(35)]) {
      expect(await p2mr.verifyCommitment(invalid, singleScript, proof)).toBe(false);
    }
  });

  it('requires even one-byte versions, 32-byte hashes and byte array inputs', async () => {
    for (const version of [-2, 0xc1, 256, 1.5, NaN]) {
      await expect(p2mr.leafHash(singleScript, version)).rejects.toThrow(RangeError);
      expect(() => p2mr.controlBlock([], version)).toThrow(RangeError);
    }
    const bad = new Uint8Array(31);
    expect(() => p2mr.scriptPubKey(bad)).toThrow(RangeError);
    expect(() => p2mr.controlBlock([bad])).toThrow(RangeError);
    expect(() => p2mr.controlBlock(null as never)).toThrow(TypeError);
    expect(() => p2mr.controlBlock(new Array(1))).toThrow(TypeError);
    await expect(p2mr.branchHash(singleRoot, bad)).rejects.toThrow(RangeError);
    await expect(p2mr.leafHash([] as never)).rejects.toThrow(TypeError);
    await expect(p2mr.leafHash(new Uint16Array(32) as never)).rejects.toThrow(TypeError);
    await expect(p2mr.leafHash(Object.create(Uint8Array.prototype))).rejects.toThrow(TypeError);
    await expect(p2mr.verifyCommitment(singleRoot, singleScript, null as never)).rejects.toThrow(TypeError);
  });

  it('snapshots Buffer views before asynchronous hashing', async () => {
    const output = Buffer.from(p2mr.scriptPubKey(singleRoot));
    const script = Buffer.from(singleScript);
    const proof = Buffer.from(p2mr.controlBlock());
    const result = p2mr.verifyCommitment(output, script, proof);
    output.fill(0);
    script.fill(0);
    proof.fill(0);
    expect(await result).toBe(true);
  });

  it('reports a missing Web Crypto provider', async () => {
    vi.stubGlobal('crypto', undefined);
    try {
      await expect(p2mr.leafHash(singleScript)).rejects.toThrow('Web Crypto');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
