/**
 * Generate SHA-256 checksums for publishable WASM assets.
 * Creates checksums.sha256 manifests in pkg/ and pkg-node/.
 */

const fs = require('node:fs');
const path = require('node:path');
const { TARGETS, hashFiles } = require('./verify-integrity.cjs');

// Validate all required files before writing either manifest.
const manifests = Object.entries(TARGETS).map(([name, files]) => {
  const dir = path.join(__dirname, '..', name);
  const manifestPath = path.join(dir, 'checksums.sha256');
  const checksums = hashFiles(dir, files);
  const existing = fs.lstatSync(manifestPath, { throwIfNoEntry: false });
  if (existing && !existing.isFile()) {
    throw new Error(`Expected a regular file: ${manifestPath}`);
  }
  return { name, manifestPath, checksums };
});

for (const { name, manifestPath, checksums } of manifests) {
  fs.writeFileSync(manifestPath, JSON.stringify(checksums, null, 2));

  console.log(`Checksums generated for ${name}:`);
  for (const [file, hash] of Object.entries(checksums)) {
    console.log(`  ${file}: ${hash}`);
  }
}
