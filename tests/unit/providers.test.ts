import { timingSafeEqual } from 'node:crypto';
import { describe, it, expect, vi } from 'vitest';
import * as auto from '../../src/auto.js';
import {
  algorithmNames, createClient, wasmProvider,
  type AlgorithmName, type CryptoProvider, type KemName, type SignatureName,
} from '../../src/providers.js';
import { nodeProvider } from '../../src/node.js';

const dsa = 'ML-DSA-65';
const kem = 'ML-KEM-768';
const slh = 'SLH-DSA-SHAKE-128f';
const message = Uint8Array.of(0, 1, 2);
const context = new Uint8Array(255).fill(12);
const publicKey = new Uint8Array(auto.ml_dsa65.params.publicKeyBytes);
const signature = new Uint8Array(auto.ml_dsa65.params.signatureBytes);

describe('provider policy and key lifetime', () => {
  it('exposes exactly the standard parameter sets', () => {
    const standard = Object.values(auto).map(algorithm => algorithm.params.name);
    expect(algorithmNames).toHaveLength(18);
    expect([...algorithmNames].sort()).toEqual(standard.sort());
    expect(Object.isFrozen(algorithmNames)).toBe(true);
  });

  it.each(algorithmNames)('generates %s through the WASM adapter', async name => {
    const client = createClient(wasmProvider, [name]);
    const pair = await client.keygen(name);
    const algorithm = Object.values(auto).find(entry => entry.params.name === name)!;
    expect(pair.publicKey.length).toBe(algorithm.params.publicKeyBytes);
    expect(pair.privateKey.algorithm).toBe(name);
    await client.destroy(pair.privateKey);
  });

  it('requires an explicit allowlist with supported names and no draft or legacy options', () => {
    // @ts-expect-error A JavaScript caller may omit the required destroy method.
    expect(() => createClient({ algorithms: [kem] }, [kem])).toThrow('provider');
    const malformed = { ...wasmProvider, algorithms: kem as unknown as AlgorithmName[] };
    expect(() => createClient(malformed, [kem])).toThrow('provider');
    expect(() => createClient(wasmProvider, [])).toThrow('allowlist');
    expect(() => createClient(wasmProvider, kem as unknown as AlgorithmName[])).toThrow('allowlist');
    for (const name of ['SHRINCS', 'legacy', 'constructor', '__proto__', 'ml-kem-768']) {
      expect(() => createClient(wasmProvider, [name as AlgorithmName])).toThrow('Unsupported');
    }
    expect(() => createClient({ ...wasmProvider, algorithms: [kem] }, [dsa])).toThrow('Unsupported');
  });

  it('isolates provider methods and parameters from later edits to the auto entry point', async () => {
    const client = createClient(wasmProvider, [kem]);
    const params = auto.ml_kem768.params;
    const bytes = params.publicKeyBytes;
    const spy = vi.spyOn(auto.ml_kem768, 'keygen');
    try {
      params.publicKeyBytes = 0;
      const pair = await client.keygen(kem);
      expect(spy).not.toHaveBeenCalled();
      expect(pair.publicKey.length).toBe(bytes);
      await client.destroy(pair.privateKey);
    } finally {
      params.publicKeyBytes = bytes;
      spy.mockRestore();
    }
  });

  it('copies the policy and rejects unlisted algorithm requests', async () => {
    const policy: AlgorithmName[] = [slh];
    const client = createClient(wasmProvider, policy);
    policy.push(dsa, kem);
    await expect(client.keygen(kem)).rejects.toThrow('allowlist');
    await expect(client.open(dsa, 'signing')).rejects.toThrow('allowlist');
    await expect(client.encapsulate(kem, publicKey)).rejects.toThrow('allowlist');
    await expect(client.verify(dsa, publicKey, message, signature)).rejects.toThrow('allowlist');
  });

  it('rejects forged, foreign and destroyed handles and mismatched operations', async () => {
    const client = createClient(wasmProvider, [dsa, kem]);
    const other = createClient(wasmProvider, [dsa]);
    const signing = await client.keygen(dsa);
    const recipient = await client.keygen(kem);
    const handle = signing.privateKey;
    expect(Object.isFrozen(handle)).toBe(true);
    expect(JSON.parse(JSON.stringify(handle))).toEqual({ algorithm: dsa });
    await expect(other.sign(handle, message)).rejects.toThrow('Unknown');
    await expect(client.sign({ ...handle }, message)).rejects.toThrow('Unknown');
    await expect(client.sign(recipient.privateKey, message)).rejects.toThrow('signature algorithm');
    await expect(client.decapsulate(handle, message)).rejects.toThrow('KEM algorithm');
    await expect(client.encapsulate(dsa as KemName, publicKey)).rejects.toThrow('KEM algorithm');
    await expect(client.verify(kem as SignatureName, publicKey, message, signature)).rejects.toThrow('signature algorithm');
    await client.destroy(recipient.privateKey);
    await client.destroy(handle);
    await expect(client.sign(handle, message)).rejects.toThrow('destroyed');
    await expect(client.destroy(handle)).rejects.toThrow('destroyed');
  });

  it('checks bytes, lengths and signature contexts', async () => {
    const client = createClient(wasmProvider, [dsa, kem]);
    const pair = await client.keygen(dsa);
    await expect(client.sign(pair.privateKey, [] as unknown as Uint8Array)).rejects.toThrow('Uint8Array');
    await expect(client.sign(pair.privateKey, message, new Uint8Array(256))).rejects.toThrow('255');
    await expect(client.verify(dsa, publicKey, message, message)).rejects.toThrow('bytes');
    await expect(client.encapsulate(kem, message)).rejects.toThrow('bytes');
    await client.destroy(pair.privateKey);
  });
});

describe('adapter boundary', () => {
  const provider: CryptoProvider<string> = {
    algorithms: [dsa, kem],
    async open(_, reference) { return { publicKey, privateKey: reference }; },
    destroy() {},
  };

  it('can use a sign-only remote key and snapshots inputs before yielding', async () => {
    const destroy = vi.fn();
    const client = createClient({
      ...provider,
      async sign(name, key, data, ctx) {
        await Promise.resolve();
        expect(name).toBe(dsa);
        expect(key).toBe('signing-key');
        expect(data).toEqual(message);
        expect(ctx).toEqual(context);
        return signature;
      },
      destroy,
    }, [dsa]);
    const pair = await client.open(dsa, 'signing-key');
    const data = Buffer.from(message);
    const ctx = Buffer.from(context);
    const pending = client.sign(pair.privateKey, data, ctx);
    data.fill(0);
    ctx.fill(0);
    expect(await pending).toEqual(signature);
    await client.destroy(pair.privateKey);
    expect(destroy).toHaveBeenCalledWith('signing-key');
  });

  it('propagates provider failures and revokes handles even when release fails', async () => {
    const client = createClient({
      ...provider,
      async sign() { throw new Error('backend unavailable'); },
      async destroy() { throw new Error('release failed'); },
    }, [dsa]);
    const { privateKey } = await client.open(dsa, 'signing-key');
    await expect(client.sign(privateKey, message)).rejects.toThrow('backend unavailable');
    await expect(client.destroy(privateKey)).rejects.toThrow('release failed');
    await expect(client.sign(privateKey, message)).rejects.toThrow('destroyed');
  });

  it('rejects unsupported operations without silently changing providers', async () => {
    const client = createClient(provider, [dsa, kem]);
    const signing = await client.open(dsa, 'signing');
    const recipient = createClient({
      ...provider, async keygen() {
        return { publicKey: new Uint8Array(auto.ml_kem768.params.publicKeyBytes), privateKey: 'receiver' };
      },
    }, [kem]);
    const pair = await recipient.keygen(kem);
    await expect(client.keygen(dsa)).rejects.toThrow('support keygen');
    await expect(client.sign(signing.privateKey, message)).rejects.toThrow('support sign');
    await expect(client.verify(dsa, publicKey, message, signature)).rejects.toThrow('support verify');
    await expect(client.encapsulate(kem, publicKey)).rejects.toThrow('support encapsulate');
    await expect(recipient.decapsulate(pair.privateKey, message)).rejects.toThrow('support decapsulate');
    await expect(createClient(wasmProvider, [dsa]).open(dsa, 'key')).rejects.toThrow('support open');
    await client.destroy(signing.privateKey);
    await recipient.destroy(pair.privateKey);
  });

  it('fails closed on malformed keys, signatures, KEM outputs and truthy non-booleans', async () => {
    const destroy = vi.fn();
    const client = createClient({
      ...provider, destroy,
      async keygen() { return { publicKey, privateKey: null as unknown as string }; },
      async sign() { return message; },
      async verify() { return 1 as unknown as boolean; },
      async encapsulate() {
        return { ciphertext: new Uint8Array(auto.ml_kem768.params.ciphertextBytes), sharedSecret: message };
      },
    }, [dsa, kem]);
    await expect(client.open(dsa, '')).rejects.toThrow('reference');
    await expect(client.keygen(dsa)).rejects.toThrow('Missing');
    await expect(client.open(kem, 'wrong-key')).rejects.toThrow('bytes');
    expect(destroy).toHaveBeenCalledWith('wrong-key');
    const pair = await client.open(dsa, 'signing');
    await expect(client.sign(pair.privateKey, message)).rejects.toThrow('bytes');
    await expect(client.verify(dsa, publicKey, message, signature)).rejects.toThrow('boolean');
    await expect(client.encapsulate(kem, new Uint8Array(auto.ml_kem768.params.publicKeyBytes))).rejects.toThrow('32 bytes');
    await client.destroy(pair.privateKey);
  });
});

describe('standard operations', () => {
  const native = Number(process.versions.node.split('.')[0]) >= 26;
  const wasm = createClient(wasmProvider, [kem, dsa, slh]);
  it('exposes the native adapter only with raw-key support', () => {
    expect(nodeProvider.algorithms).toEqual(native ? algorithmNames : []);
  });

  const peer = native ? createClient(nodeProvider, [kem, dsa, slh]) : wasm;
  it.each([dsa, slh] as const)('preserves %s signatures and contexts in both directions', async name => {
    for (const [signer, verifier] of [[peer, wasm], [wasm, peer]]) {
      const pair = await signer.keygen(name);
      try {
        const sig = await signer.sign(pair.privateKey, message, context);
        expect(await verifier.verify(name, pair.publicKey, message, sig, context)).toBe(true);
        expect(await verifier.verify(name, pair.publicKey, message, sig)).toBe(false);
      } finally {
        await signer.destroy(pair.privateKey);
      }
    }
  });

  it('exchanges ML-KEM secrets in both directions', async () => {
    for (const [recipient, sender] of [[peer, wasm], [wasm, peer]]) {
      const pair = await recipient.keygen(kem);
      const sent = await sender.encapsulate(kem, pair.publicKey);
      const secret = await recipient.decapsulate(pair.privateKey, sent.ciphertext);
      expect(timingSafeEqual(sent.sharedSecret, secret)).toBe(true);
      sent.sharedSecret.fill(0);
      secret.fill(0);
      await recipient.destroy(pair.privateKey);
    }
  });
});
