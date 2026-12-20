# Authenticate a release

The release workflow builds two npm-compatible tarballs. Only the full archive goes to npm. The [standards-only archive](STANDARDS-BUILD.md), a copy of the full archive, the [evidence ZIP](SECURITY-ASSURANCE.md) and an outer checksum manifest are GitHub release assets. Older releases may lack these files.

## Verify a release

After publication, use a trusted checkout of the **reviewed release commit**. Confirm its SHA through your change-control process. These commands assume the checkout is at the repository root, the GitHub CLI is authenticated, and Python 3.11+ is available. Use a new directory for downloads.

```sh
set -eu
repo=fzheng/fips-crypto
version=$(node -p 'require("./package.json").version')
tag="v$version"
commit=$(git rev-parse HEAD)
test "$(git rev-parse "$tag^{commit}")" = "$commit"
out=$(mktemp -d)
gh release download "$tag" --repo "$repo" --dir "$out" \
  --pattern '*.tgz' --pattern '*-security-evidence.zip' --pattern SHA256SUMS
full="fips-crypto-$version.tgz"
standard="fips-crypto-standards-$version.tgz"
bundle="fips-crypto-$version-security-evidence.zip"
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
npm pack "fips-crypto@$version" --ignore-scripts --registry=https://registry.npmjs.org/ \
  --pack-destination "$out/registry"
cmp "$out/$full" "$out/registry/$full"
```

For a registry installation, run `npm audit signatures` in the consuming project with its lockfile. Inspect the [npm provenance](https://docs.npmjs.com/generating-provenance-statements/) for the repository, workflow and commit above. A local tarball installation uses the GitHub attestation instead. After verifying the source and installing, run `node node_modules/fips-crypto/dist/verify-integrity.cjs`. It checks the packaged WASM and binding files using manifests shipped beside the verifier. See [runtime trust limits](SECURITY-MODEL.md#supply-chain-integrity).

## How the release is produced

1. A read-only build job checks the tag, package name and current main commit, installs from lockfiles, builds both archives and [repeats both builds](REPRODUCIBLE-BUILDS.md). It requires matching bytes, the package file policy, independent interoperability checks, browser scenarios and scans.
2. A separate job verifies the exact set of filenames, manifest digest and package bytes, then [attests](https://github.com/actions/attest) the two archives and ZIP. It does not check out project code.
3. A separate [trusted npm publisher](https://docs.npmjs.com/trusted-publishers/) rechecks digests and publishes only the tested full tarball with lifecycle scripts disabled and provenance requested.
4. After npm succeeds, a job with repository write access verifies the files, prepares release notes, attaches the four assets and downloads them to check the published bytes. The publishing jobs never run the package.
5. For releases after 2.2.0, a read-only job verifies the public npm copy against the same build artifact and tagged source.

## Automatic npm verification

The **Verify published npm package and README** job runs after GitHub release creation. It rechecks the build manifest, then performs these checks against `https://registry.npmjs.org/` without publishing credentials.

- Check the exact version, tarball URL and SHA-512 integrity. Stable releases must be npm's `latest`. Compare the registry's README Markdown with the tagged `README.md` byte for byte. The npm website renders and caches that text separately. For a prerelease outside `latest`, the package-level README belongs to another version, so only the archive and installed README are compared with the tag.
- Download the exact version with `npm pack` and compare it byte for byte with the tested tarball. Install in a temporary project with a fresh cache and lifecycle scripts disabled. Verify the lockfile, absence of runtime dependencies and every installed file, including the README.
- Run `npm audit signatures` and check the verified provenance against the archive digest, repository, workflow, tag and commit.

Missing versions, stale README text, delayed signatures and temporary connection errors trigger another attempt after 30 seconds for up to 25 minutes. An integrity mismatch, invalid signature or wrong source commit fails immediately. A failed check leaves both publications in place. [Retry only the failed jobs](../CONTRIBUTING.md#browser-and-release-checks) after investigating.

## Manual npm verification

Open [Verify npm package and README](https://github.com/fzheng/fips-crypto/actions/workflows/verify-npm.yml) in GitHub Actions. Select **Run workflow**, leave the branch on `main`, enter the existing release tag (for example, `v2.2.0`) and run it. The equivalent CLI command is

```sh
gh workflow run verify-npm.yml --repo fzheng/fips-crypto --ref main -f tag=v2.2.0
```

This read-only workflow downloads the full GitHub release archive and verifies its attestation against the Publish workflow, tag and release commit. It reads `package.json` and `README.md` from that commit and runs the current verifier. It works for 2.2.0 and compatible later releases even after CI artifacts expire. It cannot publish packages, create releases or move tags.

The [automatic checks](#automatic-npm-verification) and retry window apply. When a newer stable version is already `latest`, the manual run compares the requested release's archived and installed README with its tag. The run summary identifies when the registry Markdown belongs to the newer version. Check the summary for the source commit and package SHA-256 digest.

## Run the verifier locally

To repeat the check from a matching release checkout that includes the verifier, use the tag, commit and authenticated downloads from [Verify a release](#verify-a-release). Use Python 3.11+ and the workflow's Node.js version with npm supporting `--include-attestations`.

```sh
python3 -B scripts/security/verify_npm.py "$tag" "$commit" "$out"
```

## What the scans cover

- npm audit includes development dependencies. cargo-audit checks the Rust lockfile with the RustSec database. The [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/) receives public npm and crates.io dependency names and versions from the lockfiles. Scan metadata includes query time, advisory counts or service details where available and RustSec warnings. It excludes untracked tools, the operating system and third-party services. A new advisory can change the result after release.
- [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) scans each tarball and every unpacked file. Signatures must be at most 72 hours old. Failures to update, stale signatures, missing scans, nonzero detections or known dependency vulnerabilities stop publication. No package contents are uploaded to a malware scanning service.
- CI also checks Clippy, CodeQL and pull-request dependency changes. Scheduled OpenSSF Scorecard results are workflow artifacts. Dependabot checks for updates. These separate jobs are outside the ZIP.

A clean scan cannot establish absence of malicious behavior or unknown flaws. Independent review, restricted build permissions, protected tags, trusted asset delivery and ongoing monitoring remain necessary. See [response procedures](VULNERABILITY-MANAGEMENT.md).
