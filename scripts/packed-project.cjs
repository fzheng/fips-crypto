#!/usr/bin/env node

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const NPM_BIN = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const NODE_BIN = process.execPath;

function run(command, args, cwd) {
  return execFileSync(command, args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

// npm run supplies npm_execpath, including on Windows. Avoid interpolating paths in a shell.
function runNpm(args, cwd) {
  if (process.env.npm_execpath) {
    return run(NODE_BIN, [process.env.npm_execpath, ...args], cwd);
  }
  return run(NPM_BIN, args, cwd);
}

function installPackage(tempRoot, archive) {
  const tarballPath = archive ? path.resolve(archive) : path.join(tempRoot,
    runNpm(['pack', '--ignore-scripts', '--silent', '--pack-destination', tempRoot], ROOT).trim());
  if (!tarballPath.endsWith('.tgz') || !fs.statSync(tarballPath).isFile()) {
    throw new Error('Expected a local npm package archive');
  }
  const projectDir = path.join(tempRoot, 'project');
  fs.mkdirSync(projectDir, { recursive: true });
  fs.writeFileSync(
    path.join(projectDir, 'package.json'),
    JSON.stringify({ name: 'fips-crypto-pack-smoke', private: true }, null, 2) + '\n',
  );

  runNpm(['install', '--offline', '--ignore-scripts', '--no-fund', '--no-package-lock', '--no-audit', tarballPath], projectDir);

  return projectDir;
}

module.exports = { installPackage, run };
