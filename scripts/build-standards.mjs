#!/usr/bin/env node
// Build a second npm-compatible archive without reusing the full distribution's
// bindings, compiler output or Cargo target directory.
import { execFileSync } from 'node:child_process';
import {
  copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync,
  rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const dest = resolve(process.argv[2] ?? '.');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
if (pkg.name !== 'fips-crypto' || !/^\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(pkg.version)) {
  throw new Error('Invalid package identity');
}

const modules = ['index', 'auto', 'ml-dsa', 'ml-kem', 'slh-dsa', 'node', 'providers'];
const extras = [
  'docs/PROVIDERS.md', 'examples/providers.mjs', 'examples/browser-worker.mjs',
  'examples/browser-worker-sign.mjs', 'examples/worker-shared.mjs',
];
const stage = realpathSync(mkdtempSync(join(tmpdir(), 'fips-crypto-standards-')));
const env = { ...process.env, CARGO_TARGET_DIR: join(stage, 'target') };
// Cargo's encoded form also handles paths containing spaces.
const flags = process.env.CARGO_ENCODED_RUSTFLAGS?.split('\x1f')
  ?? process.env.RUSTFLAGS?.split(/\s+/).filter(Boolean) ?? [];
const cargoHome = process.env.CARGO_HOME || join(homedir(), '.cargo');
env.CARGO_ENCODED_RUSTFLAGS = [...flags, '--remap-path-prefix=' + cargoHome + '=/cargo',
  '--remap-path-prefix=' + stage + '=/src'].join('\x1f');

function run(file, ...args) {
  execFileSync(file, args, { cwd: stage, env, stdio: 'inherit' });
}

try {
  for (const file of [
    'Cargo.toml', 'Cargo.lock', 'rust/Cargo.toml', 'rust/src', 'rust/LICENSE',
    'tsconfig.json', 'tsconfig.cjs.json', 'LICENSE', 'scripts/patch-wasm.cjs',
    'scripts/generate-checksums.cjs', 'scripts/verify-integrity.cjs', 'scripts/prepare-dist.cjs',
    ...[...modules, 'bytes', 'types'].map(name => 'src/' + name + '.ts'), ...extras,
  ]) {
    cpSync(join(root, file), join(stage, file), { recursive: true });
  }
  copyFileSync(join(root, 'docs/STANDARDS-BUILD.md'), join(stage, 'README.md'));
  // Keep install-time imports identical. Prevent accidentally publishing this
  // restricted variant over the full package at the registry.
  pkg.private = true;
  pkg.fipsCryptoProfile = 'standards';
  pkg.description = 'Standards-only build of fips-crypto for ML-KEM, ML-DSA and SLH-DSA.';
  pkg.files = ['dist', ...extras];
  pkg.exports = Object.fromEntries(modules.map(name => {
    const path = name === 'index' ? '.' : './' + name;
    if (!pkg.exports[path]) throw new Error('Missing export ' + path);
    return [path, pkg.exports[path]];
  }));
  delete pkg.keywords;
  delete pkg.scripts;
  delete pkg.devDependencies;
  writeFileSync(join(stage, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');

  for (const [target, out] of [['web', 'pkg'], ['nodejs', 'pkg-node']]) {
    run('wasm-pack', 'build', 'rust', '--target', target, '--release',
      '--out-dir', '../' + out, '--', '--locked', '--no-default-features');
  }
  run(process.execPath, 'scripts/patch-wasm.cjs');
  run(process.execPath, 'scripts/generate-checksums.cjs');
  symlinkSync(join(root, 'node_modules'), join(stage, 'node_modules'), 'junction');
  const tsc = createRequire(import.meta.url).resolve('typescript/bin/tsc');
  for (const config of ['tsconfig.json', 'tsconfig.cjs.json']) {
    run(process.execPath, tsc, '-p', config);
  }
  run(process.execPath, 'scripts/prepare-dist.cjs');
  run(process.execPath, 'dist/verify-integrity.cjs');

  const args = ['pack', '--ignore-scripts', '--silent'];
  if (env.npm_execpath) run(process.execPath, env.npm_execpath, ...args);
  else run('npm', ...args);
  const archive = join(dest, 'fips-crypto-standards-' + pkg.version + '.tgz');
  mkdirSync(dest, { recursive: true });
  copyFileSync(join(stage, pkg.name + '-' + pkg.version + '.tgz'), archive);
  console.log('Created ' + archive);
} finally {
  rmSync(stage, { recursive: true, force: true, maxRetries: 5 });
}
