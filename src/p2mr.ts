/**
 * Pay-to-Merkle-Root commitments, draft BIP 360 v0.13.0.
 * https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360.mediawiki
 *
 * For offline experiments only. Nodes that do not enforce this proposal
 * treat a version 2 witness program as anyone-can-spend. Never fund it.
 */

import { checkBytes } from './bytes.js';

const MAX_DEPTH = 128;
const TAPSCRIPT = 0xc0;

function checkHash(hash: Uint8Array): void {
  checkBytes(hash);
  if (hash.length !== 32) throw new RangeError('Expected a 32-byte hash');
}

function checkVersion(version: number): void {
  if (!Number.isInteger(version) || version < 0 || version > 0xfe || (version & 1)) {
    throw new RangeError('Leaf version must be an even byte');
  }
}

// Bitcoin CompactSize encodes multi-byte lengths in little-endian order.
function compactSize(size: number): Uint8Array {
  if (size < 253) return Uint8Array.of(size);
  const [width, marker] = size <= 0xffff ? [2, 0xfd] : size <= 0xffffffff ? [4, 0xfe] : [8, 0xff];
  const encoded = new Uint8Array(1 + width);
  encoded[0] = marker;
  for (let i = 1; i <= width; i++) {
    encoded[i] = size & 0xff;
    size = Math.floor(size / 256);
  }
  return encoded;
}

// BIP 340 tagged SHA-256. Copy the caller's bytes before yielding to Web Crypto.
function taggedHash(tag: string) {
  let prefix: ArrayBuffer | undefined;
  return async (...parts: Uint8Array[]): Promise<Uint8Array> => {
    const data = new Uint8Array(64 + parts.reduce((size, part) => size + part.length, 0));
    let offset = 64;
    for (const part of parts) {
      data.set(part, offset);
      offset += part.length;
    }
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) throw new Error('P2MR hashing requires Web Crypto');
    prefix ??= await subtle.digest('SHA-256', new TextEncoder().encode(tag));
    data.set(new Uint8Array(prefix), 0);
    data.set(new Uint8Array(prefix), 32);
    return new Uint8Array(await subtle.digest('SHA-256', data));
  };
}

const tapLeaf = taggedHash('TapLeaf');
const tapBranch = taggedHash('TapBranch');

/** Hash a raw script. The version and CompactSize length are added here. */
async function leafHash(script: Uint8Array, leafVersion = TAPSCRIPT): Promise<Uint8Array> {
  checkBytes(script);
  checkVersion(leafVersion);
  return tapLeaf(Uint8Array.of(leafVersion), compactSize(script.length), script);
}

/** Combine two child hashes in BIP 341 lexicographic order. */
async function branchHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  checkHash(left);
  checkHash(right);
  for (let i = 0; i < 32; i++) {
    if (left[i] < right[i]) break;
    if (left[i] > right[i]) return tapBranch(right, left);
  }
  return tapBranch(left, right);
}

/** Encode OP_2 PUSH32 followed by the script tree root. Never send funds here. */
function scriptPubKey(root: Uint8Array): Uint8Array {
  checkHash(root);
  const output = new Uint8Array(34);
  output.set([0x52, 0x20]);
  output.set(root, 2);
  return output;
}

/** Encode 0–128 sibling hashes in order from the leaf toward the root. */
function controlBlock(path: readonly Uint8Array[] = [], leafVersion = TAPSCRIPT): Uint8Array {
  checkVersion(leafVersion);
  if (!Array.isArray(path)) throw new TypeError('Expected an array of sibling hashes');
  if (path.length > MAX_DEPTH) throw new RangeError('P2MR depth exceeds 128');
  const block = new Uint8Array(1 + path.length * 32);
  block[0] = leafVersion | 1; // P2MR mandates this bit and omits the internal key.
  for (let i = 0; i < path.length; i++) {
    checkHash(path[i]);
    block.set(path[i], 1 + 32 * i);
  }
  return block;
}

/**
 * Check script inclusion only. A match says nothing about script execution,
 * signature validity or whether a transaction can spend an output.
 */
async function verifyCommitment(
  output: Uint8Array,
  script: Uint8Array,
  control: Uint8Array
): Promise<boolean> {
  checkBytes(output);
  checkBytes(script);
  checkBytes(control);
  if (output.length !== 34 || control.length % 32 !== 1 || control.length > 1 + 32 * MAX_DEPTH) {
    return false;
  }
  const expected = new Uint8Array(output);
  const proof = new Uint8Array(control);
  if (expected[0] !== 0x52 || expected[1] !== 0x20 || !(proof[0] & 1)) return false;
  let root = await leafHash(script, proof[0] & 0xfe);
  for (let i = 1; i < proof.length; i += 32) {
    root = await branchHash(root, proof.subarray(i, i + 32));
  }
  return root.every((byte, i) => byte === expected[i + 2]);
}

/** Experimental draft BIP 360 v0.13.0 commitments. Never use for real funds. */
export const p2mr = Object.freeze({
  leafHash,
  branchHash,
  scriptPubKey,
  controlBlock,
  verifyCommitment,
});
