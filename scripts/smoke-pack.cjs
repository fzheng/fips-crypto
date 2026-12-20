#!/usr/bin/env node

const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { installPackage, run } = require('./packed-project.cjs');
const { checkInstalled } = require('./security/check-installed.cjs');
const NODE_BIN = process.execPath;

function runNode(script, cwd) {
  return run(NODE_BIN, ['-e', script], cwd);
}

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fips-crypto-pack-smoke-'));

try {
  const projectDir = installPackage(tempRoot, process.argv[2]);
  const installedDir = path.join(projectDir, 'node_modules', 'fips-crypto');
  checkInstalled(projectDir);
  const nativeExamples = ['examples/node-ml-dsa.mjs', 'examples/node-ml-kem.mjs', 'examples/providers.mjs'];
  const bitcoinExample = 'examples/bitcoin-proposals.mjs';
  const nodeWorker = 'examples/node-worker.mjs';
  for (const file of [
    'docs/GOVERNMENT.md', 'docs/SECURITY-ASSURANCE.md', 'docs/STANDARDS-COMPLIANCE.md',
    'docs/SUPPLY-CHAIN.md', 'docs/REPRODUCIBLE-BUILDS.md', 'docs/THREAT-MODEL.md',
    'docs/SECURITY-AUDITS.md', 'docs/VULNERABILITY-MANAGEMENT.md', 'docs/DEPENDENCIES.md',
    'docs/STANDARDS-BUILD.md', 'docs/PROVIDERS.md', 'docs/API.md',
    'docs/BITCOIN.md', 'docs/INTEROPERABILITY.md', 'docs/MIGRATION.md', 'docs/SECURITY-MODEL.md',
    'docs/SECURITY-REVIEW.md', 'SECURITY.md', 'CHANGELOG.md', 'CONTRIBUTING.md',
    'docs/PERFORMANCE.md', 'docs/BROWSERS.md', 'examples/worker-shared.mjs',
    'examples/browser-worker.mjs', 'examples/browser-worker-sign.mjs', nodeWorker,
    bitcoinExample, ...nativeExamples,
  ]) {
    if (!fs.existsSync(path.join(installedDir, file))) throw new Error(`Missing packed file: ${file}`);
  }

  // Verify the published reader journeys, including links inside the guides.
  const read = file => fs.readFileSync(path.join(installedDir, file), 'utf8');
  const installedPkg = JSON.parse(read('package.json'));
  const repository = 'https://github.com/fzheng/fips-crypto';
  const pinned = repository + '/blob/v' + installedPkg.version + '/';
  const readme = read('README.md');
  assert(readme.split(/\r?\n/).includes('npm install fips-crypto@' + installedPkg.version), 'Stale README version');
  const intro = readme.split('\n## ')[0];
  if (!intro.includes('(' + pinned + 'docs/GOVERNMENT.md)') || !intro.includes('(#bitcoin-post-quantum-research)') ||
      !readme.includes('## Bitcoin post-quantum research')) throw new Error('Missing README navigation');
  const guides = fs.readdirSync(path.join(installedDir, 'docs')).map(file => path.join('docs', file));
  for (const file of ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', ...guides]) {
    for (const [, link] of read(file).matchAll(/\]\(([^)\s]+)\)/g)) {
      // npm can rewrite relative README links to the default branch. Check
      // the release-pinned paths against this archive before a tag exists.
      const pinnedFile = file === 'README.md' && link.startsWith(pinned);
      if (!pinnedFile && file === 'README.md' && !link.startsWith('#') &&
          (!/^https?:/.test(link) || link.startsWith(repository + '/blob/') || link.startsWith(repository + '/tree/'))) {
        throw new Error('Expected a version-pinned README link: ' + link);
      }
      if (!pinnedFile && /^https?:/.test(link)) continue;
      const [relative, fragment] = (pinnedFile ? link.slice(pinned.length) : link).split('#');
      const target = relative ? path.join(path.dirname(file), relative) : file;
      if (target.startsWith('..') || !fs.statSync(path.join(installedDir, target), { throwIfNoEntry: false })?.isFile()) {
        throw new Error(`Broken link in ${file}: ${link}`);
      }
      if (fragment) {
        const headings = Array.from(read(target).matchAll(/^#+ (.+)$/gm),
          m => m[1].toLowerCase().replace(/[^a-z0-9 -]/g, '').replaceAll(' ', '-'));
        if (!headings.includes(fragment)) throw new Error(`Missing heading in ${file}: ${link}`);
      }
    }
  }

  const reference = read('docs/API.md');
  for (const page of [readme, reference]) {
    const snippets = [...page.matchAll(/^```(?:js|javascript)\r?\n([\s\S]*?)^```[ \t]*\r?$/gm)];
    if (page === readme && !snippets[0]?.[1].includes('fips-crypto/providers')) {
      throw new Error('Expected a provider client as the first README JavaScript example');
    }
    for (const [, script] of snippets) run(NODE_BIN, ['--input-type=module', '-e', script], projectDir);
  }

  // Compare the published size tables with all 18 installed parameter sets.
  const algorithms = JSON.parse(runNode("console.log(JSON.stringify(require('fips-crypto/auto')))", projectDir));
  const rows = reference.split('\n').filter(line => line.startsWith('|'));
  for (const [name, { params }] of Object.entries(algorithms)) {
    const matches = rows.filter(row => row.includes('`' + name + '`'));
    assert.equal(matches.length, 1, 'Expected one size row for ' + name);
    const numbers = matches[0].split('|').map(cell => cell.trim().replaceAll(',', ''))
      .filter(cell => /^\d+$/.test(cell)).map(Number);
    const category = params.securityCategory ?? { 128: 1, 192: 3, 256: 5 }[params.securityLevel];
    const outputs = params.signatureBytes ? [params.signatureBytes] : [params.ciphertextBytes, params.sharedSecretBytes];
    assert.deepEqual(numbers, [category, params.publicKeyBytes, params.secretKeyBytes, ...outputs], name);
  }

  // Execute the installed examples as a consumer would. Native raw keys require Node 26+.
  run(NODE_BIN, [path.join(installedDir, bitcoinExample)], projectDir);
  run(NODE_BIN, [path.join(installedDir, nodeWorker)], projectDir);
  const binaries = fs.readdirSync(path.join(installedDir, 'dist'), { recursive: true })
    .filter(name => name.endsWith('.wasm'));
  if (binaries.length !== 1 || binaries[0] !== path.join('pkg', 'fips_crypto_wasm_bg.wasm')) {
    throw new Error('Expected one shared WASM binary in the installed package');
  }
  if (Number(process.versions.node.split('.')[0]) >= 26) {
    for (const file of nativeExamples) {
      run(NODE_BIN, [path.join(installedDir, file)], projectDir);
    }
    if (process.argv.includes('--interop')) {
      const check = path.join(projectDir, 'test-interop.mjs');
      fs.copyFileSync(path.join(__dirname, 'test-interop.mjs'), check);
      console.log(run(NODE_BIN, [check], projectDir));
    }
  }

  const cjsOutput = runNode(`
    (async () => {
      const mod = require('fips-crypto');
      require('node:assert/strict').equal(mod.VERSION, ${JSON.stringify(installedPkg.version)});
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
      require('node:assert/strict').equal(mod.VERSION, ${JSON.stringify(installedPkg.version)});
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
        const { createClient, wasmProvider } = ${load}('fips-crypto/providers');
        const { nodeProvider } = ${load}('fips-crypto/node');
        assert.equal(typeof createClient, 'function');
        assert.ok(wasmProvider && nodeProvider);
        for (const suffix of ['', '/auto', '/ml-kem', '/providers']) {
          const entry = ${load}('fips-crypto' + suffix);
          assert(!('encapsulateDeterministicForTests' in entry));
        }
        const { encapsulateDeterministicForTests } = ${load}('fips-crypto/testing');
        const { ml_kem768 } = ${load}('fips-crypto/auto');
        const kem = await ml_kem768.keygen();
        kem.secretKey.fill(0);
        const seed = new Uint8Array(32).fill(42);
        const test = await encapsulateDeterministicForTests('ML-KEM-768', kem.publicKey, seed);
        const expected = await ml_kem768.encapsulate(kem.publicKey, seed);
        const { timingSafeEqual } = require('node:crypto');
        assert(timingSafeEqual(test.ciphertext, expected.ciphertext));
        assert(timingSafeEqual(test.sharedSecret, expected.sharedSecret));
        test.sharedSecret.fill(0);
        expected.sharedSecret.fill(0);
        await assert.rejects(encapsulateDeterministicForTests('ML-KEM-768', kem.publicKey), TypeError);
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
    import { createClient, wasmProvider } from 'fips-crypto/providers';
    import { nodeProvider } from 'fips-crypto/node';
    createClient(nodeProvider, ['ML-DSA-65']);
    import { init } from 'fips-crypto';
    import { ml_kem768 } from 'fips-crypto/auto';
    import { ml_dsa65 } from 'fips-crypto/ml-dsa';
    import { ml_kem512 } from 'fips-crypto/ml-kem';
    import { slh_dsa_sha2_128f } from 'fips-crypto/slh-dsa';
    import { shrincs, p2mr, type ShrincsTree } from 'fips-crypto/bitcoin';
    import { recoverV1KeyPair } from 'fips-crypto/legacy';
    import { encapsulateDeterministicForTests } from 'fips-crypto/testing';
    await init();
    for (const alg of [ml_kem768, ml_dsa65, ml_kem512, slh_dsa_sha2_128f]) await alg.keygen();
    const { publicKey } = await ml_kem768.keygen();
    const client = createClient(wasmProvider, ['ML-KEM-768']);
    await client.encapsulate('ML-KEM-768', publicKey);
    const seed = new Uint8Array(32);
    // @ts-expect-error A client never takes caller-supplied encapsulation randomness.
    await client.encapsulate('ML-KEM-768', publicKey, seed);
    // @ts-expect-error The deterministic test API requires a seed.
    await encapsulateDeterministicForTests('ML-KEM-768', publicKey);
    // @ts-expect-error Explicit undefined must not request random encapsulation.
    await encapsulateDeterministicForTests('ML-KEM-768', publicKey, undefined);
    // @ts-expect-error Only ML-KEM names are supported.
    await encapsulateDeterministicForTests('ML-DSA-65', publicKey, seed);
    const result = await encapsulateDeterministicForTests('ML-KEM-768', publicKey, seed);
    const ciphertext: Uint8Array = result.ciphertext;
    const sharedSecret: Uint8Array = result.sharedSecret;
    // Preserve 2.x callers with an optional seed on both raw and auto entry points.
    function existingCaller(pk: Uint8Array, optional?: Uint8Array) {
      return ml_kem768.encapsulate(pk, optional);
    }
    await ml_kem768.encapsulate(publicKey);
    await ml_kem512.encapsulate((await ml_kem512.keygen()).publicKey, seed);
    const tree: ShrincsTree = { shape: 'UXMSS', depth: 3 };
    const keys = await shrincs.keygen(undefined, tree);
    const msg = new Uint8Array(32);
    const sig: Uint8Array = await shrincs.sign(keys.secretKey, msg);
    const ok: boolean = await shrincs.verify(keys.publicKey, msg, sig);
    const output: Uint8Array = p2mr.scriptPubKey(await p2mr.leafHash(msg));
    await recoverV1KeyPair('ML-DSA-44', msg);
  `);
  // Check every shipped declaration, including internal dependencies that
  // might not be reached by the example consumer.
  const typesDir = path.join(installedDir, 'dist', 'types');
  const declarations = fs.readdirSync(typesDir)
    .filter(file => file.endsWith('.d.ts')).map(file => path.join(typesDir, file));
  run(NODE_BIN, [require.resolve('typescript/bin/tsc'), '--noEmit', '--strict',
    '--target', 'ES2022', '--module', 'NodeNext', 'consumer.mts', ...declarations], projectDir);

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

  console.log('Packed artifact smoke test passed');
} finally {
  fs.rmSync(tempRoot, { recursive: true, force: true });
}
