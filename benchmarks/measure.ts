import { test, type BenchFn, type BenchCompareOptions } from 'vitest';

// Vitest 5 exposes bench on each test context. Keep one measurement per test.
export function measure(name: string, operation: BenchFn, options?: BenchCompareOptions) {
  test(name, { timeout: 60_000 }, async ({ bench }) => {
    // Keep the previous Tinybench sampling budget across the v2 to v6 upgrade.
    await bench(name, operation).run({
      time: 500, iterations: 10, warmupTime: 100, warmupIterations: 5, ...options,
    });
  });
}
