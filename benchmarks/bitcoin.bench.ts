import { describe } from 'vitest';
import { measure } from './measure.js';
import { shrincs, p2mr } from '../src/bitcoin.js';
import vectors from '../tests/vectors/shrincs-vectors.json';

const message = new Uint8Array(32);
const { publicKey, secretKey } = await shrincs.keygen();
const signature = await shrincs.sign(secretKey, message);
const v = vectors.find(v => v.counter === 0)!;
const pk = Buffer.from(v.publicKey, 'hex');
const sig = Buffer.from(v.signature, 'hex');
const empty = new Uint8Array();

describe('SHRINCS draft BIP 363', () => {
  measure('keygen UXMSS depth 255', async () => { await shrincs.keygen(); }, { iterations: 2 });
  measure('stateless sign including key validation', async () => {
    await shrincs.sign(secretKey, message);
  }, { iterations: 2 });
  measure('verify stateless', async () => { await shrincs.verify(publicKey, message, signature); });
  measure('verify stateful depth 1', async () => { await shrincs.verify(pk, empty, sig); });
});

describe('P2MR draft BIP 360', () => {
  measure('leaf hash', async () => { await p2mr.leafHash(message); });
});
