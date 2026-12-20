# Authenticate a release

The 2.2.0 workflow builds two npm-compatible tarballs. Only the full archive goes to npm. The [standards-only archive](STANDARDS-BUILD.md), a copy of the full archive, the [evidence ZIP](SECURITY-ASSURANCE.md) and an outer checksum manifest are GitHub release assets. Older releases may lack these files.

## Verify a release

After publication, use a trusted checkout of the **reviewed release commit**. Confirm its SHA through your change-control process. These commands assume the checkout is at the repository root, the GitHub CLI is authenticated, and Python 3.11+ is available. Use a new directory for downloads.

```sh
set -eu
repo=fzheng/fips-crypto
tag=v2.2.0
commit=$(git rev-parse HEAD)
test "$(git rev-parse "$tag^{commit}")" = "$commit"
out=$(mktemp -d)
gh release download "$tag" --repo "$repo" --dir "$out" \
  --pattern '*.tgz' --pattern '*-security-evidence.zip' --pattern SHA256SUMS
full=fips-crypto-2.2.0.tgz
standard=fips-crypto-standards-2.2.0.tgz
bundle=fips-crypto-2.2.0-security-evidence.zip
for file in "$full" "$standard" "$bundle"; do
  gh attestation verify "$out/$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/publish.yml" \
    --source-ref "refs/tags/$tag" --source-digest "$commit"
done
npm run security:verify -- "$out/$bundle" "$out/$full" "$out/$standard" --release
```

[GitHub attestation verification](https://cli.github.com/manual/gh_attestation_verify) checks the signer and artifact. The project verifier reads both archives and the ZIP without installing or extracting them. It checks the version, source commit, lockfiles, archive digests, package layout, inventories, scenario coverage and required scan results. It checks every internal member against the ZIP manifest. Treat the outer `SHA256SUMS` as a convenience for transfer checks. It does not authenticate itself. Stop on any failure.

Compare the registry copy of the **full** package in the same shell. Use the npm registry you intend to trust.

```sh
mkdir "$out/registry"
npm pack fips-crypto@2.2.0 --ignore-scripts --registry=https://registry.npmjs.org/ \
  --pack-destination "$out/registry"
cmp "$out/$full" "$out/registry/$full"
```

For a registry installation, run `npm audit signatures` in the consuming project with its lockfile. Inspect the [npm provenance](https://docs.npmjs.com/generating-provenance-statements/) for the repository, workflow and commit above. A local tarball installation uses the GitHub attestation instead. After verifying the source and installing, run `node node_modules/fips-crypto/dist/verify-integrity.cjs`. It checks the packaged WASM and binding files using manifests shipped beside the verifier. See [runtime trust limits](SECURITY-MODEL.md#supply-chain-integrity).

## How the release is produced

1. A read-only build job checks the tag, package name and current main commit, installs from lockfiles, builds both archives and [repeats both builds](REPRODUCIBLE-BUILDS.md). It requires matching bytes, the package file policy, independent interoperability checks, browser scenarios and scans.
2. A separate job verifies the exact set of filenames, manifest digest and package bytes, then [attests](https://github.com/actions/attest) the two archives and ZIP. It does not check out project code.
3. A separate [trusted npm publisher](https://docs.npmjs.com/trusted-publishers/) rechecks digests and publishes only the tested full tarball with lifecycle scripts disabled and provenance requested.
4. After npm succeeds, a job with repository write access verifies the files, prepares release notes, attaches the four assets and downloads them to check the published bytes. The publishing jobs never run the package.

## What the scans cover

- npm audit includes development dependencies. cargo-audit checks the Rust lockfile with the RustSec database. The [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/) receives public npm and crates.io dependency names and versions from the lockfiles. Scan metadata includes query time, advisory counts or service details where available and RustSec warnings. It excludes untracked tools, the operating system and third-party services. A new advisory can change the result after release.
- [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) scans each tarball and every unpacked file. Signatures must be at most 72 hours old. Failures to update, stale signatures, missing scans, nonzero detections or known dependency vulnerabilities stop publication. No package contents are uploaded to a malware scanning service.
- CI also checks Clippy, CodeQL and pull-request dependency changes. Scheduled OpenSSF Scorecard results are workflow artifacts. Dependabot checks for updates. These separate jobs are outside the ZIP.

A clean scan cannot establish absence of malicious behavior or unknown flaws. Independent review, restricted build permissions, protected tags, trusted asset delivery and ongoing monitoring remain necessary. See [response procedures](VULNERABILITY-MANAGEMENT.md).
