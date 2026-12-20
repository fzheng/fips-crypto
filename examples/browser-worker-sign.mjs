import { signOnce } from './worker-shared.mjs';

// Accept one request. Never send private key material or raw exceptions.
self.addEventListener('message', async ({ data }) => {
  try {
    self.postMessage(await signOnce(data));
  } catch {
    self.postMessage({ error: true });
  } finally {
    self.close();
  }
}, { once: true });
