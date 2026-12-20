const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const DIST_DIR = path.join(ROOT, 'dist');
const wasmModules = ['ml-kem.js', 'ml-dsa.js', 'slh-dsa.js'];
// The full build also has a lazy loader for the optional entry points.
if (fs.existsSync(path.join(ROOT, 'src', 'wasm.ts'))) wasmModules.push('wasm.js');

function copyFreshDir(srcDir, destDir) {
  fs.rmSync(destDir, { recursive: true, force: true });
  fs.cpSync(srcDir, destDir, { recursive: true });

  const gitignorePath = path.join(destDir, '.gitignore');
  if (fs.existsSync(gitignorePath)) {
    fs.rmSync(gitignorePath);
  }
}

function replaceInFile(filePath, searchValue, replaceValue) {
  const content = fs.readFileSync(filePath, 'utf8');
  fs.writeFileSync(filePath, content.replaceAll(searchValue, replaceValue));
}

copyFreshDir(path.join(ROOT, 'pkg'), path.join(DIST_DIR, 'pkg'));
copyFreshDir(path.join(ROOT, 'pkg-node'), path.join(DIST_DIR, 'pkg-node'));

// Keep package metadata consistent with the single shared binary and the
// side-effecting web initialization wrapper. Raw bindings are internal.
// The private loadWasm helper is the only declaration that imports them.
fs.rmSync(path.join(DIST_DIR, 'types', 'wasm.d.ts'), { force: true });
for (const name of ['pkg', 'pkg-node']) {
  const dir = path.join(DIST_DIR, name);
  const manifest = path.join(dir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
  delete pkg.files;
  delete pkg.types;
  if (name === 'pkg') pkg.sideEffects = ['./fips_crypto_wasm.js'];
  fs.writeFileSync(manifest, JSON.stringify(pkg, null, 2) + '\n');
  for (const file of fs.readdirSync(dir)) {
    if (file.endsWith('.d.ts')) fs.unlinkSync(path.join(dir, file));
  }
}

fs.copyFileSync(
  path.join(ROOT, 'scripts', 'verify-integrity.cjs'),
  path.join(DIST_DIR, 'verify-integrity.cjs'),
);

fs.writeFileSync(
  path.join(DIST_DIR, 'cjs', 'package.json'),
  JSON.stringify({ type: 'commonjs' }, null, 2) + '\n',
);

for (const file of wasmModules) {
  replaceInFile(
    path.join(DIST_DIR, 'cjs', file),
    "../pkg/fips_crypto_wasm.js",
    "../pkg-node/fips_crypto_wasm.js",
  );
}

// Create Node.js-specific ESM build that uses pkg-node instead of pkg (bundler target).
// The web target fetches a URL. Node verifies and reads the shared file locally.
copyFreshDir(path.join(DIST_DIR, 'esm'), path.join(DIST_DIR, 'node-esm'));
for (const file of wasmModules) {
  replaceInFile(
    path.join(DIST_DIR, 'node-esm', file),
    "../pkg/fips_crypto_wasm.js",
    "../pkg-node/fips_crypto_wasm.js",
  );
}

console.log('Prepared dist/ for publication');
