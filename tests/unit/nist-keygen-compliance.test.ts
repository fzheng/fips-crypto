import { createHash } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  init,
  ml_kem512, ml_kem768, ml_kem1024,
  ml_dsa44, ml_dsa65, ml_dsa87,
  slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_shake_128s, slh_dsa_shake_128f,
  slh_dsa_sha2_192s, slh_dsa_sha2_192f, slh_dsa_shake_192s, slh_dsa_shake_192f,
  slh_dsa_sha2_256s, slh_dsa_sha2_256f, slh_dsa_shake_256s, slh_dsa_shake_256f,
} from '../../src/index.js';
import fixtures from '../vectors/nist-keygen.json';

const algorithms = [
  ml_kem512, ml_kem768, ml_kem1024,
  ml_dsa44, ml_dsa65, ml_dsa87,
  slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_shake_128s, slh_dsa_shake_128f,
  slh_dsa_sha2_192s, slh_dsa_sha2_192f, slh_dsa_shake_192s, slh_dsa_shake_192f,
  slh_dsa_sha2_256s, slh_dsa_sha2_256f, slh_dsa_shake_256s, slh_dsa_shake_256f,
];

function sha256(bytes: Uint8Array) {
  return createHash('sha256').update(bytes).digest('hex');
}

// The expected digests are from NIST's ACVP outputs, independent of our keygen.
describe('NIST ACVP key generation', () => {
  beforeAll(init);

  it('covers all 18 parameter sets with distinct cases in each group', () => {
    expect(fixtures.groups.map(g => g.variant).sort()).toEqual(algorithms.map(a => a.params.name).sort());
    for (const group of fixtures.groups) {
      expect(group.tests).toHaveLength(group.variant.startsWith('SLH-') ? 1 : 25);
      expect(new Set(group.tests.map(t => t.tcId)).size).toBe(group.tests.length);
    }
  });

  for (const { variant, tests } of fixtures.groups) {
    const alg = algorithms.find(a => a.params.name === variant);
    if (!alg) throw new Error(`Unknown ACVP parameter set ${variant}`);
    // ML-KEM-1024 case 61 catches a zero NTT residue encoded as q.
    it.each(tests)(`${variant} tcId $tcId reproduces both encoded keys`, async (vector) => {
      const { publicKey, secretKey } = await alg.keygen(Buffer.from(vector.seed, 'hex'));
      expect(sha256(publicKey)).toBe(vector.sha256PublicKey);
      expect(sha256(secretKey)).toBe(vector.sha256SecretKey);
    });
  }
});
