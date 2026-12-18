#!/usr/bin/env node

/**
 * Verify both WASM targets and their JavaScript loaders. This file is also
 * shipped as dist/verify-integrity.cjs, so it must stay self-contained.
 */

const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');

// Never use filenames supplied by the manifest to access the filesystem.
const TARGETS = {
  pkg: ['fips_crypto_wasm_bg.wasm', 'fips_crypto_wasm_bg.js', 'fips_crypto_wasm.js'],
  'pkg-node': ['fips_crypto_wasm_bg.wasm', 'fips_crypto_wasm.js'],
};

function readFile(file) {
  if (!fs.lstatSync(file).isFile()) {
    throw new Error(`Expected a regular file: ${file}`);
  }
  return fs.readFileSync(file);
}

function hashFiles(dir, files) {
  if (!fs.lstatSync(dir).isDirectory()) {
    throw new Error(`Expected a directory: ${dir}`);
  }
  // A newly generated binding must be added to the allowlist before shipping.
  if (fs.readdirSync(dir).some(name => /\.(?:[cm]?js|wasm)$/i.test(name) && !files.includes(name))) {
    throw new Error(`Unexpected JavaScript or WASM file in ${dir}`);
  }
  return Object.fromEntries(files.map(file => [
    file, crypto.createHash('sha256').update(readFile(path.join(dir, file))).digest('hex'),
  ]));
}

function verify(dir, files) {
  const actual = hashFiles(dir, files);
  const expected = JSON.parse(readFile(path.join(dir, 'checksums.sha256')).toString('utf8'));
  if (!expected || typeof expected !== 'object' || Array.isArray(expected) ||
      Object.keys(expected).length !== files.length ||
      !files.every(file => Object.hasOwn(expected, file) &&
        typeof expected[file] === 'string' && /^[0-9a-f]{64}$/.test(expected[file]))) {
    throw new Error('Invalid or incomplete checksums.sha256');
  }

  for (const file of files) {
    if (actual[file] !== expected[file]) {
      throw new Error(`${file}: HASH MISMATCH (expected ${expected[file]}, got ${actual[file]})`);
    }
    console.log(`  [OK]   ${file}`);
  }
}

function main() {
  const root = path.resolve(__dirname, '..');
  const dist = path.join(root, 'dist');
  // An installed package has only dist/. A source build may also have the
  // original targets, which must be complete if either one is present.
  const bases = [dist];
  if (Object.keys(TARGETS).some(name => fs.existsSync(path.join(root, name)))) {
    bases.push(root);
  }

  for (const base of bases) {
    for (const [name, files] of Object.entries(TARGETS)) {
      const dir = path.join(base, name);
      console.log(`\nVerifying ${path.relative(root, dir)}/:`);
      verify(dir, files);
    }
  }
  console.log('\nAll checksums verified OK');
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(`  [FAIL] ${error.message}\nINTEGRITY CHECK FAILED`);
    process.exitCode = 1;
  }
}

module.exports = { TARGETS, hashFiles };
