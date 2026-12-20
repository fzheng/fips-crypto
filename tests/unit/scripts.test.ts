/**
 * Run the real build scripts and installed CLI against isolated copies.
 * No test should modify the artifacts used by other test workers.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..');
const WASM = 'fips_crypto_wasm_bg.wasm';
const LOADER = 'fips_crypto_wasm.js';
const BINDINGS = 'fips_crypto_wasm_bg.js';
const MANIFEST = 'checksums.sha256';
const VERIFY = 'verify-integrity.cjs';
const GENERATE = 'generate-checksums.cjs';
const PATCH = 'patch-wasm.cjs';
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'fips-crypto-scripts-'));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function copyTargets(destination: string) {
  for (const name of ['pkg', 'pkg-node']) {
    cpSync(join(ROOT, name), join(destination, name), { recursive: true });
  }
}

function copyBuild() {
  copyTargets(dir);
  mkdirSync(join(dir, 'scripts'));
  for (const name of [GENERATE, VERIFY, PATCH]) {
    cpSync(join(ROOT, 'scripts', name), join(dir, 'scripts', name));
  }
}

function run(...parts: string[]) {
  const result = spawnSync(process.execPath, [join(dir, ...parts)], {
    cwd: dir,
    encoding: 'utf8',
  });
  if (result.error) throw result.error;
  return { status: result.status, output: result.stdout + result.stderr };
}

function digest(file: string) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

describe('scripts/generate-checksums.cjs', () => {
  beforeEach(copyBuild);

  it.each([
    ['pkg', [WASM, BINDINGS, LOADER]],
    ['pkg-node', [LOADER]],
  ] as const)('generates a reproducible, complete manifest for %s', (target, files) => {
    const path = join(dir, target, MANIFEST);
    const before = readFileSync(path, 'utf8');
    rmSync(path);
    expect(run('scripts', GENERATE).status).toBe(0);
    const after = readFileSync(path, 'utf8');
    expect(after).toBe(before);
    expect(JSON.parse(after)).toEqual(Object.fromEntries(
      files.map(file => [file, digest(join(dir, target, file))]),
    ));
  });

  it.each([
    ['pkg', BINDINGS],
    ['pkg', WASM],
    ['pkg-node', LOADER],
  ])('does not rewrite either manifest when %s/%s is missing', (target, file) => {
    const path = join(dir, 'pkg', MANIFEST);
    writeFileSync(path, 'original');
    rmSync(join(dir, target, file));
    const result = run('scripts', GENERATE);
    expect(result.status).toBe(1);
    expect(result.output).toContain(file);
    expect(readFileSync(path, 'utf8')).toBe('original');
  });

  it.skipIf(process.platform === 'win32')('refuses to overwrite a linked manifest', () => {
    const path = join(dir, 'pkg-node', MANIFEST);
    const outside = join(dir, 'other-file');
    writeFileSync(outside, 'original');
    rmSync(path);
    symlinkSync(outside, path);
    expect(run('scripts', GENERATE).status).toBe(1);
    expect(readFileSync(outside, 'utf8')).toBe('original');
  });
});

describe('scripts/verify-integrity.cjs', () => {
  beforeEach(() => {
    const dist = join(dir, 'dist');
    copyTargets(dist);
    cpSync(join(ROOT, 'scripts', VERIFY), join(dist, VERIFY));
  });

  function expectFailure(reason?: string) {
    const result = run('dist', VERIFY);
    expect(result.status).toBe(1);
    expect(result.output).toContain('[FAIL]');
    expect(result.output).toContain('INTEGRITY CHECK FAILED');
    expect(result.output).not.toContain('All checksums verified OK');
    if (reason) expect(result.output).toContain(reason);
  }

  it('verifies both installed targets without source artifacts', () => {
    const result = run('dist', VERIFY);
    expect(result.status).toBe(0);
    expect(result.output).toContain('All checksums verified OK');
    expect(result.output.match(/\[OK\]/g)).toHaveLength(4);
    for (const file of [WASM, LOADER, BINDINGS]) {
      expect(result.output).toContain(`[OK]   ${file}`);
    }
  });

  it('checks source build artifacts too when present', () => {
    copyBuild();
    expect(run('scripts', VERIFY).status).toBe(0);
    writeFileSync(join(dir, 'pkg-node', LOADER), '// changed');
    expectFailure('HASH MISMATCH');
  });

  it.each(['pkg', 'pkg-node'])('fails if dist/%s is missing despite valid sources', target => {
    copyBuild();
    rmSync(join(dir, 'dist', target), { recursive: true });
    expectFailure(target);
  });

  it('fails if both manifests are missing', () => {
    for (const name of ['pkg', 'pkg-node']) rmSync(join(dir, 'dist', name, MANIFEST));
    expectFailure(MANIFEST);
  });

  it('fails if only the Node manifest is missing', () => {
    rmSync(join(dir, 'dist', 'pkg-node', MANIFEST));
    expectFailure(MANIFEST);
  });

  it.each(['invalid JSON', '{}', '[]', 'null'])('rejects manifest %s', text => {
    writeFileSync(join(dir, 'dist', 'pkg', MANIFEST), text);
    expectFailure();
  });

  it('rejects a manifest that omits the WASM digest', () => {
    const path = join(dir, 'dist', 'pkg', MANIFEST);
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    delete manifest[WASM];
    writeFileSync(path, JSON.stringify(manifest));
    expectFailure('Invalid or incomplete');
  });

  it('rejects duplicate digest entries even when the last digest matches', () => {
    const path = join(dir, 'dist', 'pkg', MANIFEST);
    const raw = readFileSync(path, 'utf8');
    expect(raw.startsWith('{')).toBe(true);
    writeFileSync(path, `{"${WASM}":"${'0'.repeat(64)}",${raw.slice(1)}`);
    expectFailure('Invalid or incomplete');
  });

  it('rejects a mixed installation even when both target manifests match', () => {
    const web = join(dir, 'dist', 'pkg');
    const binary = join(web, WASM);
    writeFileSync(binary, 'different build');
    const manifest = JSON.parse(readFileSync(join(web, MANIFEST), 'utf8'));
    manifest[WASM] = digest(binary);
    writeFileSync(join(web, MANIFEST), JSON.stringify(manifest));
    expectFailure('Node loader does not pin');
  });

  it.each(['missing', 'duplicate'])('rejects a %s Node digest pin despite a matching manifest', mode => {
    const node = join(dir, 'dist', 'pkg-node');
    const loader = join(node, LOADER);
    const pin = `const __expectedHash = '${digest(join(dir, 'dist', 'pkg', WASM))}';`;
    const revised = readFileSync(loader, 'utf8').replace(pin, mode === 'missing' ? '' : pin + '\n' + pin);
    writeFileSync(loader, revised);
    writeFileSync(join(node, MANIFEST), JSON.stringify({ [LOADER]: digest(loader) }));
    expectFailure('Node loader does not pin');
  });

  it('rejects an unexpected path even if its digest is correct', () => {
    const path = join(dir, 'dist', 'pkg', MANIFEST);
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    manifest['../' + VERIFY] = digest(join(dir, 'dist', VERIFY));
    writeFileSync(path, JSON.stringify(manifest));
    expectFailure('Invalid or incomplete');
  });

  it.each([false, '0'.repeat(63), 'z'.repeat(64)])('rejects invalid digest %s', value => {
    const path = join(dir, 'dist', 'pkg-node', MANIFEST);
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    manifest[WASM] = value;
    writeFileSync(path, JSON.stringify(manifest));
    expectFailure('Invalid or incomplete');
  });

  it('fails when a required file is missing', () => {
    rmSync(join(dir, 'dist', 'pkg', BINDINGS));
    expectFailure(BINDINGS);
  });

  it('rejects an untracked binding in the package', () => {
    writeFileSync(join(dir, 'dist', 'pkg', 'extra.js'), '// unexpected');
    expectFailure('Unexpected JavaScript or WASM file');
  });

  it('rejects a second WASM file even if the contents match', () => {
    cpSync(join(dir, 'dist', 'pkg', WASM), join(dir, 'dist', 'pkg-node', WASM));
    expectFailure('Unexpected JavaScript or WASM file');
  });

  it('fails when a file was changed', () => {
    writeFileSync(join(dir, 'dist', 'pkg', WASM), 'changed');
    expectFailure('HASH MISMATCH');
  });

  it.skipIf(process.platform === 'win32')('rejects symlinks to matching files', () => {
    const path = join(dir, 'dist', 'pkg', WASM);
    cpSync(path, join(dir, WASM));
    rmSync(path);
    symlinkSync(join(dir, WASM), path);
    expectFailure('Expected a regular file');
  });
});

describe('scripts/patch-wasm.cjs', () => {
  beforeEach(copyBuild);

  it.each([
    ['pkg', BINDINGS],
    ['pkg-node', LOADER],
  ])('removes eval-like debug strings from %s/%s and its published copy', (target, name) => {
    for (const base of [dir, join(ROOT, 'dist')]) {
      const content = readFileSync(join(base, target, name), 'utf8');
      expect(content).not.toContain('`Function(');
      expect(content).toMatch(/`\[Function \$\{(?:val\.)?name\}\]`/);
    }
  });

  it('rewrites both wasm-bindgen debug labels without changing the surrounding expressions', () => {
    const path = join(dir, 'pkg', 'sample.js');
    const source = [
      'function oldLabel(name) { return `Function(${name})`; }',
      'function newLabel(val) { return val.name ? `Function(${val.name})` : "Function"; }',
    ];
    writeFileSync(path, source.join('\n'));
    expect(run('scripts', PATCH).status).toBe(0);
    expect(readFileSync(path, 'utf8')).toBe([
      'function oldLabel(name) { return `[Function ${name}]`; }',
      'function newLabel(val) { return val.name ? `[Function ${val.name}]` : "Function"; }',
    ].join('\n'));
  });

  it('embeds the current hash before instantiation and can run again unchanged', () => {
    const loader = join(dir, 'pkg-node', LOADER);
    const original = readFileSync(loader, 'utf8');
    const hash = digest(join(dir, 'pkg', WASM));
    expect(original).toContain(`const __expectedHash = '${hash}'`);
    expect(original).toContain('WASM integrity check failed');
    // Simulate fresh wasm-bindgen output by removing only the inserted guard.
    const bare = original.replace(/const __expectedHash = [\s\S]*?(?=const wasmModule = )/, '')
      .replace('../pkg/' + WASM, WASM);
    cpSync(join(dir, 'pkg', WASM), join(dir, 'pkg-node', WASM));
    expect(bare).not.toContain('__expectedHash');
    writeFileSync(loader, bare);
    for (let i = 0; i < 2; i++) {
      expect(run('scripts', PATCH).status).toBe(0);
      expect(readFileSync(loader, 'utf8')).toBe(original);
    }
  });

  it('blocks a build if the real Node loader changes even with an old copy present', () => {
    const loader = join(dir, 'pkg-node', LOADER);
    cpSync(loader, join(dir, 'pkg-node', 'stale.js'));
    writeFileSync(loader, '// unknown loader');
    const result = run('scripts', PATCH);
    expect(result.status).toBe(1);
    expect(result.output).toContain('Unable to verify the Node WASM integrity guard');
  });

  it('rejects a second unguarded instantiation in the Node loader', () => {
    const loader = join(dir, 'pkg-node', LOADER);
    writeFileSync(loader, readFileSync(loader, 'utf8') + '\nnew WebAssembly.Module(wasmBytes);');
    const result = run('scripts', PATCH);
    expect(result.status).toBe(1);
    expect(result.output).toContain('Unable to verify the Node WASM integrity guard');
  });

  it('rejects different target binaries before sharing one', () => {
    const loader = join(dir, 'pkg-node', LOADER);
    writeFileSync(loader, readFileSync(loader, 'utf8').replace('../pkg/' + WASM, WASM));
    writeFileSync(join(dir, 'pkg-node', WASM), 'different binary');
    const result = run('scripts', PATCH);
    expect(result.status).toBe(1);
    expect(result.output).toContain('Node and browser WASM binaries differ');
  });

  it('fails closed on an unknown web initializer', () => {
    writeFileSync(join(dir, 'pkg', LOADER), '// unknown loader');
    const result = run('scripts', PATCH);
    expect(result.status).toBe(1);
    expect(result.output).toContain('Unexpected wasm-bindgen web loader');
  });

  it('blocks a build if the shared binary is missing', () => {
    rmSync(join(dir, 'pkg', WASM));
    const result = run('scripts', PATCH);
    expect(result.status).toBe(1);
    expect(result.output).toContain(WASM);
  });

  it('rejects a changed binary both when rechecking the guard and at load time', () => {
    writeFileSync(join(dir, 'pkg', WASM), 'changed');
    const patch = run('scripts', PATCH);
    expect(patch.status).toBe(1);
    expect(patch.output).toContain('Unable to verify the Node WASM integrity guard');
    const load = run('pkg-node', LOADER);
    expect(load.status).toBe(1);
    expect(load.output).toContain('WASM integrity check failed');
  });
});
