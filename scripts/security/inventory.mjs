// Build a single lockfile graph for both SBOM formats without loading package code.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const read = path => readFileSync(path, 'utf8');
const hash = data => createHash('sha256').update(data).digest('hex');
const run = (command, ...args) => execFileSync(command, args, {
  encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
}).trim();
const properties = fields => Object.entries(fields).map(([key, value]) => ({
  name: 'fips-crypto:' + key, value,
}));

function npmPackages(lock, manifest) {
  assert.equal(lock.lockfileVersion, 3);
  const packages = lock.packages;
  const root = packages[''];
  assert.equal(root.name, manifest.name);
  assert.equal(root.version, manifest.version);
  assert.deepEqual(root.devDependencies, manifest.devDependencies);
  for (const p of [root, manifest]) {
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies']) {
      assert(!p[field] || Object.keys(p[field]).length === 0, 'Unexpected runtime npm dependencies');
    }
  }

  // Keep separate lockfile placements, even for repeated versions. Resolve
  // hoisted dependencies by walking up the lockfile, never local node_modules.
  const paths = Object.keys(packages).filter(Boolean).sort();
  const refs = new Map(paths.map((path, i) => [path, 'npm-' + i]));
  function edges(path, p) {
    const deps = { ...p.dependencies, ...p.optionalDependencies, ...p.peerDependencies, ...p.devDependencies };
    const result = [];
    for (const name of Object.keys(deps).sort()) {
      let at = path;
      let ref;
      for (;;) {
        ref = refs.get((at ? at + '/' : '') + 'node_modules/' + name);
        if (ref || !at) break;
        at = at.slice(0, Math.max(0, at.lastIndexOf('/node_modules/')));
      }
      if (ref) result.push(ref);
      else assert(p.optionalDependencies?.[name] || p.peerDependenciesMeta?.[name]?.optional,
        'Missing npm dependency in lockfile: ' + name);
    }
    return result;
  }

  const components = paths.map(path => {
    const p = packages[path];
    assert.equal(p.dev, true, 'Expected a development-only npm lockfile');
    const name = p.name ?? path.split('node_modules/').at(-1);
    assert.match(p.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
    assert.match(p.resolved, /^https:\/\/registry\.npmjs\.org\/[^?#]+$/);
    return {
      ref: refs.get(path), name, version: p.version, role: 'npm-development', path,
      purl: 'pkg:npm/' + name.split('/').map(encodeURIComponent).join('/') + '@' + encodeURIComponent(p.version),
      url: p.resolved, license: p.license ?? null,
      sha512: Buffer.from(p.integrity.slice(7), 'base64').toString('hex'),
      dependencies: edges(path, p),
    };
  });
  return { components, direct: edges('', root) };
}

function rustPackages(lock, version, standard) {
  // cargo metadata supplies the dependency graph and licenses, but omits
  // checksums. Read just the locked name/version/checksum triples and require
  // a one-to-one match with the resolved packages.
  const checksums = new Map();
  const blocks = lock.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    const field = key => block.match(new RegExp('^' + key + ' = "([^"]+)"$', 'm'))?.[1];
    checksums.set(field('name') + ' v' + field('version'), field('checksum'));
  }
  const cargo = (command, ...args) => run('cargo', command, '--locked', '--offline', ...args);
  const { packages, resolve, workspace_members: members } = JSON.parse(cargo('metadata', '--format-version', '1'));
  assert.equal(checksums.size, blocks.length);
  assert.equal(checksums.size, packages.length, 'Unexpected Cargo.lock coverage');
  assert.equal(members.length, 1);
  const nodes = new Map(resolve.nodes.map(node => [node.id, node]));
  const refs = new Map(packages.map((p, i) => [p.id, 'crate-' + i]));
  const workspace = packages.find(p => p.id === members[0]);
  assert.equal(workspace.name, 'fips-crypto-wasm');
  assert.equal(workspace.version, version);

  function tree(edges) {
    const lines = cargo('tree', '--target', 'wasm32-unknown-unknown', '--edges', edges,
      '--prefix', 'none', '--format', '{p}', '--color', 'never',
      ...(standard ? ['--no-default-features'] : []));
    return new Set(lines.split(/\r?\n/).map(line => {
      const key = line.split(' ').slice(0, 2).join(' ');
      assert(checksums.has(key), 'Unexpected cargo tree record');
      return key;
    }));
  }
  const target = tree('normal,no-proc-macro');
  const build = tree('normal,build');
  const components = packages.map(p => {
    const { name, version } = p;
    const key = name + ' v' + version;
    const isRoot = p === workspace;
    assert(checksums.has(key));
    if (!isRoot) {
      assert.equal(p.source, 'registry+https://github.com/rust-lang/crates.io-index');
      assert.match(checksums.get(key), /^[a-f0-9]{64}$/);
    }
    return {
      ref: refs.get(p.id), name, version,
      role: isRoot ? 'workspace' : target.has(key) ? 'wasm-target' : build.has(key) ? 'rust-build' : 'rust-lock-only',
      license: p.license?.replaceAll('/', ' OR ') ?? null,
      ...(!isRoot && {
        purl: 'pkg:cargo/' + name + '@' + version,
        url: 'https://crates.io/api/v1/crates/' + name + '/' + version + '/download',
        sha256: checksums.get(key),
      }),
      dependencies: nodes.get(p.id).dependencies.map(id => refs.get(id)),
    };
  });
  return { components, root: refs.get(workspace.id) };
}

function cyclonedxComponent(p) {
  const hashes = [];
  if (p.sha256) hashes.push({ alg: 'SHA-256', content: p.sha256 });
  if (p.sha512) hashes.push({ alg: 'SHA-512', content: p.sha512 });
  return {
    type: 'library', 'bom-ref': p.ref, name: p.name, version: p.version,
    scope: ['npm-development', 'rust-build', 'rust-lock-only'].includes(p.role) ? 'excluded' : 'required',
    ...(p.purl && { purl: p.purl }),
    ...(hashes.length && { hashes }),
    ...(p.license && { licenses: [{ expression: p.license }] }),
    properties: properties({ role: p.role, ...(p.path && { lockPath: p.path }) }),
  };
}

function spdx(components, timestamp, profile) {
  const root = components[0];
  const id = ref => 'SPDXRef-' + ref;
  const relationships = [{
    spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: id(root.ref),
  }];
  const packages = components.map(p => {
    for (const dep of p.dependencies) {
      relationships.push({ spdxElementId: id(p.ref), relationshipType: 'DEPENDS_ON', relatedSpdxElement: id(dep) });
    }
    const checksums = [];
    if (p.sha256) checksums.push({ algorithm: 'SHA256', checksumValue: p.sha256 });
    if (p.sha512) checksums.push({ algorithm: 'SHA512', checksumValue: p.sha512 });
    return {
      SPDXID: id(p.ref), name: p.name, versionInfo: p.version, downloadLocation: p.url ?? 'NOASSERTION',
      filesAnalyzed: false, licenseConcluded: 'NOASSERTION', licenseDeclared: p.license ?? 'NOASSERTION',
      copyrightText: 'NOASSERTION', comment: p.role, ...(checksums.length && { checksums }),
      ...(p.purl && { externalRefs: [{
        referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: p.purl,
      }] }),
    };
  });
  return {
    spdxVersion: 'SPDX-2.3', dataLicense: 'CC0-1.0', SPDXID: 'SPDXRef-DOCUMENT',
    name: root.name + '-' + profile + '-' + root.version,
    documentNamespace: 'https://github.com/fzheng/fips-crypto/spdx/' + profile + '/' + hash(JSON.stringify({ packages, relationships, timestamp })),
    creationInfo: { created: timestamp, creators: ['Tool: fips-crypto-inventory-' + root.version] },
    packages, relationships,
  };
}

// Public algorithm profiles, with OIDs from the NIST CSOR registry. The
// signature identifiers refer to pure message signing, without prehashing.
function cryptoAssets(standard) {
  const assets = [];
  function add(name, specification, primitive, cryptoFunctions, details = {}, oid) {
    assets.push({
      type: 'cryptographic-asset', 'bom-ref': 'algorithm-' + name, name,
      properties: properties({ specification }),
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive, cryptoFunctions, certificationLevel: ['none'], ...details },
        ...(oid && { oid: '2.16.840.1.101.3.4.' + oid }),
      },
    });
  }
  const sign = ['keygen', 'sign', 'verify'];
  const kem = ['keygen', 'encapsulate', 'decapsulate'];
  function nist(family, fips, parameter, category, oid) {
    const isKem = family === 'ML-KEM';
    add(family + '-' + parameter, 'FIPS ' + fips, isKem ? 'kem' : 'signature', isKem ? kem : sign,
      { parameterSetIdentifier: String(parameter), nistQuantumSecurityLevel: category }, oid);
  }
  [512, 768, 1024].forEach((p, i) => nist('ML-KEM', 203, p, [1, 3, 5][i], '4.' + (i + 1)));
  [44, 65, 87].forEach((p, i) => nist('ML-DSA', 204, p, [2, 3, 5][i], '3.' + (i + 17)));
  let oid = 20;
  for (const family of ['SHA2', 'SHAKE']) {
    for (const [size, category] of [[128, 1], [192, 3], [256, 5]]) {
      for (const variant of ['s', 'f']) {
        nist('SLH-DSA', 205, family + '-' + size + variant, category, '3.' + oid++);
      }
    }
  }
  if (!standard) {
    add('SHRINCS', 'Experimental draft BIP 363 v0.2.0 (stateless signing only)', 'signature', sign);
    add('P2MR', 'Experimental draft BIP 360 v0.13.0 (commitments only)', 'other', ['digest', 'verify']);
    for (const p of ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'ML-DSA-44', 'ML-DSA-87']) {
      add('legacy-' + p, 'Nonstandard v1 seed recovery only', 'other', ['keyderive']);
    }
  }
  return assets;
}

export function inventories({ version, standard, sha256 }) {
  const manifest = JSON.parse(read('package.json'));
  assert.equal(manifest.name, 'fips-crypto');
  assert.equal(manifest.version, version);
  assert.equal(typeof standard, 'boolean');
  assert.match(sha256, /^[a-f0-9]{64}$/);
  const epoch = process.env.SOURCE_DATE_EPOCH ?? run('git', 'log', '-1', '--format=%ct');
  assert.match(epoch, /^\d+$/);
  const timestamp = new Date(Number(epoch) * 1000).toISOString().replace('.000Z', 'Z');
  const profile = standard ? 'standards' : 'full';
  const npmLock = read('package-lock.json');
  const cargoLock = read('Cargo.lock');
  const npm = npmPackages(JSON.parse(npmLock), manifest);
  const rust = rustPackages(cargoLock, version, standard);
  const root = {
    ref: 'package', name: manifest.name, version, sha256, license: manifest.license, role: profile,
    purl: (standard ? 'pkg:generic/fips-crypto-standards@' : 'pkg:npm/fips-crypto@') + version,
    dependencies: [...npm.direct, rust.root],
  };
  const components = [...npm.components, ...rust.components];
  const bom = {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: { timestamp, component: cyclonedxComponent(root) },
  };
  const algorithms = cryptoAssets(standard);
  return {
    'sbom.cdx.json': {
      ...bom, components: components.map(cyclonedxComponent),
      dependencies: [root, ...components].map(p => ({ ref: p.ref, dependsOn: p.dependencies })),
    },
    'sbom.spdx.json': spdx([root, ...components], timestamp, profile),
    'cbom.cdx.json': {
      ...bom, components: algorithms,
      dependencies: [{ ref: root.ref, dependsOn: algorithms.map(a => a['bom-ref']) }],
    },
    'dependency-inventory.json': {
      ...root, profile, runtimeNpmDependencies: Object.keys(manifest.dependencies ?? {}),
      lockfileSha256: { 'package-lock.json': hash(npmLock), 'Cargo.lock': hash(cargoLock) },
      components,
    },
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [version, profile, sha256] = process.argv.slice(2);
  assert(process.argv.length === 5 && ['full', 'standards'].includes(profile),
    'Usage: node scripts/security/inventory.mjs VERSION full|standards SHA256');
  process.stdout.write(JSON.stringify(inventories({ version, standard: profile === 'standards', sha256 })));
}
