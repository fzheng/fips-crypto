#!/usr/bin/env node

const fs = require('fs');
const os = require('os');
const path = require('path');
const { installPackage, run } = require('./packed-project.cjs');
const NODE_BIN = process.execPath;

function runNode(script, cwd) {
  return run(NODE_BIN, ['-e', script], cwd);
}

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fips-crypto-pack-smoke-'));

try {
  const projectDir = installPackage(tempRoot, process.argv[2]);
  const installedDir = path.join(projectDir, 'node_modules', 'fips-crypto');
  for (const file of ['docs/BITCOIN.md', 'docs/MIGRATION.md', 'docs/SECURITY-MODEL.md', 'docs/SECURITY-REVIEW.md',
    'examples/bitcoin-proposals.mjs', 'SECURITY.md', 'CHANGELOG.md', 'CONTRIBUTING.md']) {
    if (!fs.existsSync(path.join(installedDir, file))) throw new Error(`Missing packed file: ${file}`);
  }

  const cjsOutput = runNode(`
    (async () => {
      const mod = require('fips-crypto');
      await mod.init();
      const { publicKey } = await mod.ml_kem512.keygen(new Uint8Array(64));
      console.log(publicKey.length);
    })().catch((error) => {
      console.error(error);
      process.exit(1);
    });
  `, projectDir);

  if (cjsOutput.trim() !== '800') {
    throw new Error(`Unexpected CommonJS smoke result: ${cjsOutput.trim()}`);
  }

  const esmOutput = runNode(`
    (async () => {
      const mod = await import('fips-crypto');
      await mod.init();
      const { publicKey } = await mod.ml_kem512.keygen(new Uint8Array(64));
      console.log(publicKey.length);
    })().catch((error) => {
      console.error(error);
      process.exit(1);
    });
  `, projectDir);

  if (esmOutput.trim() !== '800') {
    throw new Error(`Unexpected ESM smoke result: ${esmOutput.trim()}`);
  }

  const autoOutput = runNode(`
    (async () => {
      const mod = await import('fips-crypto/auto');
      const { publicKey } = await mod.slh_dsa_sha2_192s.keygen(new Uint8Array(72));
      console.log(publicKey.length);
    })().catch((error) => {
      console.error(error);
      process.exit(1);
    });
  `, projectDir);

  if (autoOutput.trim() !== '48') {
    throw new Error(`Unexpected auto-init smoke result: ${autoOutput.trim()}`);
  }

  for (const load of ['require', 'await import']) {
    runNode(`
      (async () => {
        const assert = require('node:assert/strict');
        const { shrincs, p2mr } = ${load}('fips-crypto/bitcoin');
        const { recoverV1KeyPair } = ${load}('fips-crypto/legacy');
        const msg = Uint8Array.of(0x6a);
        const { publicKey, secretKey } = await shrincs.keygen();
        const sig = await shrincs.sign(secretKey, msg);
        assert.equal(await shrincs.verify(publicKey, msg, sig), true);
        secretKey.fill(0);
        const output = p2mr.scriptPubKey(await p2mr.leafHash(msg));
        assert.equal(await p2mr.verifyCommitment(output, msg, p2mr.controlBlock()), true);
        const recovered = await recoverV1KeyPair('ML-KEM-768', new Uint8Array(64));
        assert.equal(recovered.publicKey.length, 1184);
      })().catch((error) => {
        console.error(error);
        process.exit(1);
      });
    `, projectDir);
  }

  fs.writeFileSync(path.join(projectDir, 'consumer.mts'), `
    import { init } from 'fips-crypto';
    import { ml_kem768 } from 'fips-crypto/auto';
    import { ml_dsa65 } from 'fips-crypto/ml-dsa';
    import { ml_kem512 } from 'fips-crypto/ml-kem';
    import { slh_dsa_sha2_128f } from 'fips-crypto/slh-dsa';
    import { shrincs, p2mr, type ShrincsTree } from 'fips-crypto/bitcoin';
    import { recoverV1KeyPair } from 'fips-crypto/legacy';
    await init();
    for (const alg of [ml_kem768, ml_dsa65, ml_kem512, slh_dsa_sha2_128f]) await alg.keygen();
    const tree: ShrincsTree = { shape: 'UXMSS', depth: 3 };
    const keys = await shrincs.keygen(undefined, tree);
    const msg = new Uint8Array(32);
    const sig: Uint8Array = await shrincs.sign(keys.secretKey, msg);
    const ok: boolean = await shrincs.verify(keys.publicKey, msg, sig);
    const output: Uint8Array = p2mr.scriptPubKey(await p2mr.leafHash(msg));
    await recoverV1KeyPair('ML-DSA-44', msg);
  `);
  run(NODE_BIN, [require.resolve('typescript/bin/tsc'), '--noEmit', '--strict',
    '--target', 'ES2022', '--module', 'NodeNext', 'consumer.mts'], projectDir);

  const installedPkg = JSON.parse(
    fs.readFileSync(path.join(installedDir, 'package.json'), 'utf8'),
  );
  const verifyBinRelative = installedPkg.bin?.['fips-crypto-verify-integrity'];
  if (verifyBinRelative !== './dist/verify-integrity.cjs') {
    throw new Error(`Unexpected bin target: ${String(verifyBinRelative)}`);
  }

  const binWrapper = process.platform === 'win32'
    ? path.join(projectDir, 'node_modules', '.bin', 'fips-crypto-verify-integrity.cmd')
    : path.join(projectDir, 'node_modules', '.bin', 'fips-crypto-verify-integrity');
  if (!fs.existsSync(binWrapper)) {
    throw new Error(`Missing installed bin wrapper: ${binWrapper}`);
  }

  const verifyOutput = run(
    NODE_BIN,
    [path.join(projectDir, 'node_modules', 'fips-crypto', verifyBinRelative.slice(2))],
    projectDir,
  );

  if (!verifyOutput.includes('All checksums verified OK')) {
    throw new Error('Integrity verifier did not report success');
  }

  console.log('Packed artifact smoke test passed');
} finally {
  fs.rmSync(tempRoot, { recursive: true, force: true });
}
