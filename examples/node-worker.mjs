// Run with Node.js 20+. The same file is the entry point for both threads.
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';
import { signOnce, verifyReply } from './worker-shared.mjs';

if (isMainThread) {
  const message = new TextEncoder().encode('A message signed in a Node.js worker');
  const worker = new Worker(new URL(import.meta.url), { workerData: message });
  let timer;
  try {
    const reply = await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Signing timed out')), 30_000);
      worker.once('message', resolve);
      worker.once('error', reject);
      worker.once('messageerror', reject);
      worker.once('exit', code => reject(new Error(`Worker exited before replying (${code})`)));
    });
    await verifyReply(message, reply);
    console.log('Verified an ML-DSA-65 signature from a Node.js worker.');
  } finally {
    clearTimeout(timer);
    await worker.terminate();
  }
} else {
  // workerData is a copy of the original message. Send only public outputs.
  parentPort.postMessage(await signOnce(workerData));
}
