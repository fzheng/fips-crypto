# Browser builds and signing workers

The 2.2.0 browser entry points load a relative WASM asset on demand. Use a production build that supports ES modules, dynamic import, `import.meta.url` and top-level `await`. Serve the output over HTTPS or localhost. The examples below use a POSIX shell, Node.js 26 for build tooling and an installed copy of `fips-crypto` 2.2.0.

Both the full npm package and the [standards-only build](STANDARDS-BUILD.md) include the browser worker files and the browser-safe [WASM provider](PROVIDERS.md). The Node worker example below is part of the full package. Keep the `fips-crypto/node` entry point out of browser bundles. The [test matrix](INTEROPERABILITY.md#local-results-for-220) exercises both distributions separately.

## Run a signing worker

The [Node.js example](../examples/node-worker.mjs) runs directly on Node.js 20+.

```bash
node ./node_modules/fips-crypto/examples/node-worker.mjs
```

It prints `Verified an ML-DSA-65 signature from a Node.js worker.` The example starts a [worker thread](https://nodejs.org/api/worker_threads.html) from its own module. The browser version starts a dedicated module worker. Both generate a disposable key inside the worker and send back only the public key and signature. The main thread verifies the reply. Each worker handles one request and exits.

### Browser project

Start in an empty application directory with the package installed. Copy the three browser example files together, preserving their names.

```bash
cp node_modules/fips-crypto/examples/browser-worker*.mjs .
cp node_modules/fips-crypto/examples/worker-shared.mjs .
```

Save this page as `index.html`.

```html
<!doctype html>
<html lang="en">
  <meta charset="utf-8">
  <title>ML-DSA worker check</title>
  <p id="result">Signing in a worker…</p>
  <script type="module" src="./app.mjs"></script>
</html>
```

Save this module as `app.mjs`.

```js
import { runWorkerExample } from './browser-worker.mjs';

const result = document.querySelector('#result');
runWorkerExample().then(
  () => { result.textContent = 'Verified the worker signature.'; },
  () => { result.textContent = 'Worker or verification failed.'; },
);
```

Choose one build below and serve the contents of `dist/` at the site root. The page should display **Verified the worker signature.** For a regular application without a worker, import from `fips-crypto/auto` in the main module. The WASM asset still needs to be available.

### Vite

Use the [Vite asset URL transform](https://vite.dev/guide/assets.html#new-url-url-import-meta-url) and an ES module worker. Save this as `vite.config.mjs`.

```js
export default {
  build: { target: 'es2022' },
  worker: { format: 'es' },
};
```

```bash
npm install --save-dev vite@8.4.4
npx vite build
npx vite preview
```

Vite rewrites the WASM and worker URLs in the production build. The test matrix covers production output. Development dependency prebundling, HMR and SSR have different loading behavior.

### esbuild

Build the worker as a second entry and keep the output files together. [esbuild code splitting](https://esbuild.github.io/api/#splitting) shares JS chunks. Copy the WASM file beside those chunks because the loader resolves its URL at runtime.

```bash
npm install --save-dev esbuild@0.28.2
npx esbuild app.mjs browser-worker-sign.mjs --bundle --minify --platform=browser \
  --format=esm --target=es2022 --splitting --outdir=dist --out-extension:.js=.mjs
cp index.html node_modules/fips-crypto/dist/pkg/fips_crypto_wasm_bg.wasm dist/
```

Preserve `browser-worker-sign.mjs` and `fips_crypto_wasm_bg.wasm` as relative filenames. If your project uses nested chunks or content hashes, configure its asset pipeline to rewrite those references.

### webpack

Save this as `webpack.config.cjs`. webpack recognizes [module worker URLs](https://webpack.js.org/guides/web-workers/) and emits the WASM asset. The existing 2.0.x `asyncWebAssembly` setting can stay enabled.

```js
module.exports = {
  mode: 'production',
  target: ['web', 'es2022'],
  entry: './app.mjs',
  output: { filename: 'app.mjs', publicPath: '/' },
  experiments: { asyncWebAssembly: true },
};
```

```bash
npm install --save-dev webpack@5.114.0 webpack-cli
npx webpack
cp index.html dist/
```

The uncompressed WASM file is about 257 KiB in this build, above webpack’s default asset size warning threshold. The asset loads on demand. Review [transfer sizes](PERFORMANCE.md#browser-bundle-sizes) against your download budget.

## Worker boundaries

- [The shared code](../examples/worker-shared.mjs) accepts unshared byte messages up to 64 KiB, snapshots the selected view before initialization and signs under a fixed example context. It clears the secret array on exit as a best effort. The browser demo rejects overlapping calls. Both examples stop waiting for a reply after 30 seconds and terminate the worker during cleanup.
- A fresh key in the reply demonstrates interoperability within the application. A real verifier needs a separately authenticated public key. Never accept an identity solely because a worker supplied a matching key and signature.
- Worker startup and loading WASM have a cost. Each worker has its own module instance and memory. The examples move key generation and signing off the main thread. Verification still runs there. For repeated jobs, consider a bounded pool with explicit cancellation, input limits and a key custody policy.
- Workers help responsiveness. They cannot defend against compromised application code. Review the [security model](SECURITY-MODEL.md) before working with private material.

## Deployment checks

Measure the first call separately from repeated operations. [Fresh Chromium results](PERFORMANCE.md#cold-start) use local responses and exclude network transfer. Check your actual asset sizes, download times and worker startup on representative devices. Exclude `fips-crypto/testing` from production code and keep fixtures separate from the application entry point.

Serve `.js` and `.mjs` as JavaScript and `.wasm` as `application/wasm`. Deploy the matching JS, worker and WASM assets together. Check the network panel for missing files, HTML fallback responses and stale cached binaries. Browser loading relies on trusted asset delivery. Only the Node loader checks the embedded binary digest.

The [browser suite](../CONTRIBUTING.md#browser-and-release-checks) uses a same-origin HTTPS fixture with this Content Security Policy on the page and worker scripts.

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'
```

Review your application's own policy before deployment. See the [tested versions and results](INTEROPERABILITY.md#local-results-for-220) and [bundle measurements](PERFORMANCE.md#browser-bundle-sizes).
