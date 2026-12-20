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

  it('keeps caller-supplied test seeds out of provider operations even in JavaScript', async () => {
    const keygen = vi.fn(wasmProvider.keygen!);
    const encapsulate = vi.fn(wasmProvider.encapsulate!);
    const client = createClient({ ...wasmProvider, keygen, encapsulate }, [kem]);
    // @ts-expect-error A JavaScript caller can still pass extra arguments.
    const recipient = await client.keygen(kem, new Uint8Array(64));
    try {
      // @ts-expect-error The extra test input must never reach an adapter.
      const sent = await client.encapsulate(kem, recipient.publicKey, new Uint8Array(32));
      sent.sharedSecret.fill(0);
      expect(keygen).toHaveBeenCalledExactlyOnceWith(kem);
      expect(encapsulate).toHaveBeenCalledExactlyOnceWith(kem, recipient.publicKey);
    } finally {
      await client.destroy(recipient.privateKey);
    }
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

  it('pins class methods, their receiver and missing operations for the client lifetime', async () => {
    class Adapter {
      algorithms = [dsa] as const;
      #session = 'pinned';
      async open() { return { publicKey, privateKey: this.#session }; }
      async sign() { return signature; }
      destroy(key: string) { expect(key).toBe(this.#session); }
    }
    const adapter: CryptoProvider<string> = new Adapter();
    const client = createClient(adapter, [dsa]);
    const replaced = vi.fn(() => { throw new Error('unexpected dispatch'); });
    adapter.open = adapter.sign = adapter.verify = adapter.destroy = replaced;
    const pair = await client.open(dsa, 'key');
    expect(await client.sign(pair.privateKey, message)).toEqual(signature);
    await expect(client.verify(dsa, publicKey, message, signature)).rejects.toThrow('support verify');
    await client.destroy(pair.privateKey);
    expect(replaced).not.toHaveBeenCalled();
  });

  it('revokes immediately, then drains all pending operations before closing a session', async () => {
    let complete!: () => void;
    let fail!: () => void;
    const destroy = vi.fn();
    const client = createClient({
      ...provider, destroy,
      sign: vi.fn()
        .mockImplementationOnce(() => new Promise(resolve => { complete = () => resolve(signature); }))
        .mockImplementationOnce(() => new Promise((_, reject) => { fail = () => reject(new Error('offline')); })),
    }, [dsa]);
    const { privateKey } = await client.open(dsa, 'session');
    const first = client.sign(privateKey, message);
    const second = client.sign(privateKey, message);
    const closing = client.destroy(privateKey);
    await expect(client.sign(privateKey, message)).rejects.toThrow('destroyed');
    await expect(client.destroy(privateKey)).rejects.toThrow('destroyed');
    complete();
    await expect(first).resolves.toEqual(signature);
    expect(destroy).not.toHaveBeenCalled();
    fail();
    await expect(second).rejects.toThrow('offline');
    await closing;
    expect(destroy).toHaveBeenCalledExactlyOnceWith('session');
  });

  it('checks lengths and context before dispatch to a custom provider', async () => {
    const verify = vi.fn();
    const client = createClient({ ...provider, verify }, [dsa]);
    const disguised = Object.defineProperty(new Uint8Array(1), 'length', { value: signature.length });
    await expect(client.verify(dsa, publicKey, message, disguised)).rejects.toThrow();
    await expect(client.verify(dsa, publicKey, message, signature, new Uint8Array(256))).rejects.toThrow('255');
    const detached = new Uint8Array(4);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    await expect(client.verify(dsa, publicKey, detached, signature)).rejects.toThrow();
    expect(verify).not.toHaveBeenCalled();
  });

  it('isolates public outputs from adjacent session data and shared secrets', async () => {
    const scratch = new Uint8Array(signature.length + 64).fill(72);
    const n = auto.ml_kem768.params.ciphertextBytes;
    const client = createClient({
      ...provider,
      async open() { return { publicKey: scratch.subarray(1, publicKey.length + 1), privateKey: 'session' }; },
      async sign() { return scratch.subarray(1, signature.length + 1); },
      async encapsulate() { return { ciphertext: scratch.subarray(0, n), sharedSecret: scratch.subarray(n, n + 32) }; },
    }, [dsa, kem]);
    const pair = await client.open(dsa, 'session');
    const sig = await client.sign(pair.privateKey, message);
    const result = await client.encapsulate(kem, new Uint8Array(auto.ml_kem768.params.publicKeyBytes));
    scratch.fill(0);
    for (const value of [pair.publicKey, sig, result.ciphertext]) {
      expect(value.buffer.byteLength).toBe(value.length);
      expect(value[0]).toBe(72);
    }
    await client.destroy(pair.privateKey);
  });

  it('rejects overlapping KEM outputs and clears discarded shared secrets', async () => {
    const pk = new Uint8Array(auto.ml_kem768.params.publicKeyBytes);
    const ciphertext = new Uint8Array(auto.ml_kem768.params.ciphertextBytes).fill(1);
    const overlap = ciphertext.subarray(1, 33);
    const secret = new Uint8Array(32).fill(2);
    const short = new Uint8Array(31).fill(3);
    const client = createClient({
      ...provider,
      async open() { return { publicKey: pk, privateKey: 'session' }; },
      encapsulate: vi.fn()
        .mockResolvedValueOnce({ ciphertext, sharedSecret: overlap })
        .mockResolvedValueOnce({ ciphertext: message, sharedSecret: secret }),
      decapsulate: vi.fn().mockResolvedValueOnce(short).mockResolvedValueOnce(null),
    }, [kem]);
    const { privateKey } = await client.open(kem, 'session');
    await expect(client.encapsulate(kem, pk)).rejects.toThrow('Overlapping');
    await expect(client.encapsulate(kem, pk)).rejects.toThrow('bytes');
    await expect(client.decapsulate(privateKey, ciphertext)).rejects.toThrow('bytes');
    await expect(client.decapsulate(privateKey, ciphertext)).rejects.toThrow('Uint8Array');
    for (const rejected of [overlap, secret, short]) expect(rejected.every(x => x === 0)).toBe(true);
    await client.destroy(privateKey);
  });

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
        return { ciphertext: new Uint8Array(auto.ml_kem768.params.ciphertextBytes), sharedSecret: message.slice() };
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
