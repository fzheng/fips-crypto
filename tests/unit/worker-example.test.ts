import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { describe, expect, it } from 'vitest';
import { ml_dsa65 } from '../../src/auto.js';

const entry = join(__dirname, '../../examples/node-worker.mjs');

// Use the actual example in another Node.js thread so it resolves the built package.
async function request(workerData: unknown) {
  const worker = new Worker(entry, { workerData, execArgv: [] });
  try {
    const [reply] = await once(worker, 'message');
    return reply as { publicKey: Uint8Array; signature: Uint8Array };
  } finally {
    await worker.terminate();
  }
}

describe('one-shot signing worker', () => {
  it('runs the complete example, prints only the result and exits promptly', () => {
    const output = execFileSync(process.execPath, [entry], { encoding: 'utf8', timeout: 10_000 });
    expect(output.trim()).toBe('Verified an ML-DSA-65 signature from a Node.js worker.');
  });

  it('returns only a verification key and a signature bound to the message and context', async () => {
    const message = Uint8Array.of(1, 2, 3);
    const context = new TextEncoder().encode('example.org/worker/v1');
    const reply = await request(message);
    expect(Object.keys(reply).sort()).toEqual(['publicKey', 'signature']);
    const { publicKey, signature } = reply;
    expect(await ml_dsa65.verify(publicKey, message, signature, context)).toBe(true);
    expect(await ml_dsa65.verify(publicKey, message, signature)).toBe(false);
    const second = await request(message);
    expect(second.publicKey).not.toEqual(publicKey);
    message[0] ^= 1;
    expect(await ml_dsa65.verify(publicKey, message, signature, context)).toBe(false);
  });

  it('rejects oversized and non-byte requests before signing', async () => {
    await expect(request(new Uint8Array(65537))).rejects.toThrow('64 KiB');
    await expect(request('message')).rejects.toThrow('message bytes');
  });

  it('rejects shared memory that a caller could change during signing', async () => {
    const shared = new Uint8Array(new SharedArrayBuffer(16));
    await expect(request(shared)).rejects.toThrow('unshared');
  });

  it('accepts the exact size bound and signs only the requested view', async () => {
    const bytes = new Uint8Array(65538).fill(1);
    const message = bytes.subarray(1, bytes.length - 1);
    const { publicKey, signature } = await request(message);
    const context = new TextEncoder().encode('example.org/worker/v1');
    expect(await ml_dsa65.verify(publicKey, message, signature, context)).toBe(true);
    expect(await ml_dsa65.verify(publicKey, bytes, signature, context)).toBe(false);
  });
});
