// Bundle this module together with browser-worker-sign.mjs and worker-shared.mjs.
import { verifyReply } from './worker-shared.mjs';

let busy = false;

export async function runWorkerExample() {
  if (busy) throw new Error('Worker already busy');
  const message = new TextEncoder().encode('A message signed in a browser worker');
  const worker = new Worker(new URL('./browser-worker-sign.mjs', import.meta.url), { type: 'module' });
  busy = true;
  let timer;
  try {
    const reply = await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Signing timed out')), 30_000);
      worker.onerror = event => {
        event.preventDefault();
        reject(new Error('Signing worker failed to run'));
      };
      worker.onmessageerror = () => reject(new Error('Could not read the worker reply'));
      worker.onmessage = ({ data }) => {
        if (!data || data.error) reject(new Error('Signing failed in the worker'));
        else resolve(data);
      };
      worker.postMessage(message);
    });
    return await verifyReply(message, reply);
  } finally {
    clearTimeout(timer);
    worker.terminate();
    busy = false;
  }
}
