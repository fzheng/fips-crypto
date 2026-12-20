// Exercise the Node adapter contract on every CI runtime, including versions
// that cannot run the real Node 26 interoperability tests.
import { afterEach, expect, it, vi } from 'vitest';
import { createClient } from '../../src/providers.js';

afterEach(() => {
  vi.doUnmock('node:crypto');
  vi.doUnmock('node:process');
  vi.resetModules();
});

it('rejects environments without the raw public key API', async () => {
  vi.doMock('node:process', () => ({ versions: { node: '24.8.0' } }));
  const { nodeProvider } = await import('../../src/node.js');
  expect(() => createClient(nodeProvider, ['ML-DSA-65'])).toThrow('Unsupported');
});

it('rejects runtimes missing KEM functions even with a recent version string', async () => {
  vi.doMock('node:process', () => ({ versions: { node: '26.0.0' } }));
  vi.doMock('node:crypto', () => ({ encapsulate: undefined }));
  const { nodeProvider } = await import('../../src/node.js');
  expect(nodeProvider.algorithms).toEqual([]);
  await expect(nodeProvider.keygen!('ML-DSA-65')).rejects.toThrow('Unsupported');
});

it('checks operation family, private key type and parameter set before native dispatch', async () => {
  const wrongKey = { type: 'private' as const, asymmetricKeyType: 'ml-dsa-44' };
  const native = {
    encapsulate: vi.fn(), decapsulate: vi.fn(), sign: vi.fn(), verify: vi.fn(),
    generateKeyPairSync: vi.fn().mockReturnValue({ privateKey: wrongKey }),
  };
  vi.doMock('node:process', () => ({ versions: { node: '26.0.0' } }));
  vi.doMock('node:crypto', () => native);
  const { nodeProvider } = await import('../../src/node.js');
  const bytes = new Uint8Array();
  // @ts-expect-error A JavaScript caller could request a nonstandard native algorithm.
  await expect(nodeProvider.keygen!('other')).rejects.toThrow('Unsupported');
  expect(native.generateKeyPairSync).not.toHaveBeenCalled();
  await expect(nodeProvider.keygen!('ML-DSA-65')).rejects.toThrow('does not match');
  // @ts-expect-error A JavaScript caller can select the wrong operation family.
  await expect(nodeProvider.sign!('ML-KEM-768', wrongKey, bytes, bytes)).rejects.toThrow('Unsupported');
  await expect(nodeProvider.sign!('ML-DSA-65', wrongKey, bytes, bytes)).rejects.toThrow('does not match');
  await expect(nodeProvider.decapsulate!('ML-KEM-768', wrongKey, bytes)).rejects.toThrow('does not match');
  // @ts-expect-error Public keys cannot sign messages.
  await expect(nodeProvider.sign!('ML-DSA-44', { ...wrongKey, type: 'public' }, bytes, bytes)).rejects.toThrow();
  expect(native.sign).not.toHaveBeenCalled();
  expect(native.decapsulate).not.toHaveBeenCalled();
});

it('passes raw public bytes, native private objects and context to the correct native operations', async () => {
  const rawSigning = new Uint8Array(1952);
  const rawKem = new Uint8Array(1184);
  const message = Uint8Array.of(42);
  const context = Uint8Array.of(17);
  const signature = new Uint8Array(3309);
  const ciphertext = new Uint8Array(1088);
  const sharedKey = new Uint8Array(32);
  const signingKey = { asymmetricKeyType: 'ml-dsa-65', type: 'private' };
  const kemKey = { asymmetricKeyType: 'ml-kem-768', type: 'private' };
  const native = {
    generateKeyPairSync: vi.fn()
      .mockReturnValueOnce({ privateKey: signingKey, publicKey: { export: () => rawSigning } })
      .mockReturnValueOnce({ privateKey: kemKey, publicKey: { export: () => rawKem } }),
    createPublicKey: vi.fn().mockReturnValueOnce('signing').mockReturnValueOnce('kem'),
    sign: vi.fn().mockReturnValue(signature),
    verify: vi.fn().mockReturnValue(false),
    encapsulate: vi.fn().mockReturnValue({ ciphertext, sharedKey }),
    decapsulate: vi.fn().mockReturnValue(sharedKey),
  };
  vi.doMock('node:process', () => ({ versions: { node: '26.0.0' } }));
  vi.doMock('node:crypto', () => native);
  const { nodeProvider } = await import('../../src/node.js');
  const client = createClient(nodeProvider, ['ML-DSA-65', 'ML-KEM-768']);
  const signing = await client.keygen('ML-DSA-65');
  expect(native.generateKeyPairSync).toHaveBeenCalledWith('ml-dsa-65');
  expect(await client.sign(signing.privateKey, message, context)).toEqual(signature);
  expect(native.sign).toHaveBeenCalledWith(null, message, { key: signingKey, context });
  expect(await client.verify('ML-DSA-65', signing.publicKey, message, signature, context)).toBe(false);
  expect(native.createPublicKey).toHaveBeenCalledWith({
    key: rawSigning, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65',
  });
  expect(native.verify).toHaveBeenCalledWith(null, message, { key: 'signing', context }, signature);
  await client.destroy(signing.privateKey);

  const recipient = await client.keygen('ML-KEM-768');
  expect(native.generateKeyPairSync).toHaveBeenCalledWith('ml-kem-768');
  const sent = await client.encapsulate('ML-KEM-768', recipient.publicKey);
  expect(native.createPublicKey).toHaveBeenCalledWith({
    key: rawKem, format: 'raw-public', asymmetricKeyType: 'ml-kem-768',
  });
  expect(native.encapsulate).toHaveBeenCalledWith('kem');
  expect(sent.sharedSecret).toBe(sharedKey);
  expect(await client.decapsulate(recipient.privateKey, sent.ciphertext)).toBe(sharedKey);
  expect(native.decapsulate).toHaveBeenCalledWith(kemKey, ciphertext);
  await client.destroy(recipient.privateKey);
});
