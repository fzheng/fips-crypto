const { execFileSync } = require('node:child_process');
const { dirname, join } = require('node:path');

// Both packages expose a "tsc" binary. Resolve the native compiler directly
// so npm's choice of node_modules/.bin/tsc cannot change the build.
const native = join(dirname(require.resolve('typescript7/package.json')), 'bin/tsc');

if (require.main === module) {
  for (const config of ['tsconfig.json', 'tsconfig.cjs.json']) {
    execFileSync(process.execPath, [native, '-p', config], { stdio: 'inherit' });
  }
}

// Check every declaration with the new compiler and the existing JS compiler
// used by ESLint and the editor compatibility tests.
function checkTypes(cwd, declarations) {
  const args = ['--strict', '--noEmit', '--target', 'ES2022', '--module', 'NodeNext',
    '--noUncheckedSideEffectImports', 'consumer.mts', ...declarations];
  for (const tsc of [native, require.resolve('typescript/bin/tsc')]) {
    execFileSync(process.execPath, [tsc, ...args], { cwd, stdio: 'inherit' });
  }
}

module.exports = { checkTypes };
