import { describe, expect, it } from 'vitest';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '../../src/auto.js';
import vectors from '../vectors/ml-dsa-vectors.json';

// FIPS 204, Algorithms 8 and 21. The last omega + k bytes contain omega
// positions (including zero padding) followed by k cumulative counts.
const sets = [
  [ml_dsa44, 80, 4],
  [ml_dsa65, 55, 6],
  [ml_dsa87, 75, 8],
] as const;

describe('ML-DSA noncanonical hints', () => {
  for (const [algorithm, omega, k] of sets) {
    it(`${algorithm.params.name} resolves false for malformed full-length signatures`, async () => {
      const vector = vectors.vectors.find(v => v.variant === algorithm.params.name)!;
      const pk = Buffer.from(vector.publicKey, 'hex');
      const message = Buffer.from(vector.message, 'hex');
      const signature = Buffer.from(vector.signature, 'hex');
      await expect(algorithm.verify(pk, message, signature)).resolves.toBe(true);

      const reject = async (mutate: (positions: Uint8Array, counts: Uint8Array) => void) => {
        const copy = new Uint8Array(signature);
        mutate(copy.subarray(-omega - k, -k), copy.subarray(-k));
        await expect(algorithm.verify(pk, message, copy)).resolves.toBe(false);
      };

      // These three mutations preserve the mathematical set of hints.
      // Accepting any of them would allow multiple encodings of one signature.
      await reject((positions, counts) => {
        expect(counts[k - 1]).toBeLessThan(omega);
        positions.copyWithin(1, 0, counts[k - 1]);
        for (let i = 0; i < k; i++) counts[i]++;
      });
      await reject((positions, counts) => {
        expect(counts[0]).toBeGreaterThan(1);
        [positions[0], positions[1]] = [positions[1], positions[0]];
      });
      await reject(positions => { positions[omega - 1] = 1; });

      await reject((_, counts) => { counts[1] = counts[0] - 1; });
      await reject((_, counts) => { counts[k - 1] = omega + 1; });
    });
  }
});
