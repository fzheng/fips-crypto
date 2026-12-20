# Dependency and cryptography inventories

Both distributions have **zero runtime npm dependencies** and no automatic installation scripts. The full package declares development tools, including `@noble/post-quantum` for comparative benchmarks. The [standards-only package](STANDARDS-BUILD.md) omits those declarations. Both use a Rust core compiled to WebAssembly. Node.js, the browser and any [external provider](PROVIDERS.md) need their own security review.

The [2.2.0 manifest](https://github.com/fzheng/fips-crypto/blob/v2.2.0/rust/Cargo.toml) declares eight direct Rust dependencies. `wasm-bindgen` and `js-sys` connect Rust and JavaScript, `getrandom` interfaces with host randomness, `sha2`, `sha3`, `shake` and `hmac` provide cryptographic primitives, and `zeroize` helps clear selected buffers. The separate `wasm-bindgen-test` dependency supports testing. Transitive packages and platform-specific packages appear in the inventories.

The [2.1.0 release](https://github.com/fzheng/fips-crypto/blob/v2.1.0/rust/Cargo.toml) had seven direct Rust dependencies. After that release, RustCrypto's [dedicated SHAKE crate](https://docs.rs/shake/0.1.0/shake/) replaced the SHAKE exports previously supplied by `sha3`. Both builds still use SHAKE128 and SHAKE256. Check the lockfile and inventory for the exact commit you deploy.

## Reading the evidence ZIP

Choose `full/` for the npm package or `standards/` for the separate release archive. Each folder contains four views of the same archive. **Match the archive SHA-256** against your download. Both packages use the same name and version.

| File | What to inspect |
| --- | --- |
| `sbom.cdx.json` | [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) software bill of materials. Start at `metadata.component` and follow `dependencies` by `bom-ref`. |
| `sbom.spdx.json` | [SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/) package inventory and dependency relationships. The first package identifies the archive. License declarations come from package metadata. No independent license review is implied. |
| `cbom.cdx.json` | CycloneDX cryptographic bill of materials covering the public algorithm profiles. Each standard parameter set lists its [NIST object identifier](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration), security category and operations. |
| `dependency-inventory.json` | Project-specific list with lockfile SHA-256 values, dependency references, declared licenses and the source archive checksums available from each lockfile. |

The CBOM covers the 18 standard parameter sets for key encapsulation and pure message signatures. The full build separately lists experimental [Bitcoin](BITCOIN.md) operations and five [v1 recovery](MIGRATION.md) derivations. Those entries have no NIST category or standard OID. The inventory records no certification. It does not enumerate internal hash calls, keys, deployed protocols or the cryptography of a host runtime or remote service.

## Interpreting the dependency graph

The full package's `fips-crypto/testing` helper calls the same ML-KEM implementation as the byte API. It adds no new cryptographic algorithm or npm dependency. The [standards-only profile](STANDARDS-BUILD.md) excludes this entry point.

The graph covers locked inputs, including development and conditional dependencies. It cannot show which individual functions remain after compiler optimization. Use the `role` field in the dependency inventory, `fips-crypto:role` in CycloneDX or the SPDX package comment to triage a finding.

| Role | Interpretation |
| --- | --- |
| `npm-development` | A development, test or build tool from `package-lock.json`, including platform variants. Duplicate versions may occupy separate lockfile paths. |
| `workspace` | The local `fips-crypto-wasm` crate. Review its source at the release commit. |
| `wasm-target` | A normal dependency in the WebAssembly target graph, excluding procedural macros. Consider these candidates for inclusion in the binary. |
| `rust-build` | An additional dependency needed by the Rust build, including procedural macros. |
| `rust-lock-only` | A locked crate outside the selected build graph, such as test or other-platform dependencies. |

CycloneDX marks development, build-only and lock-only components as excluded from runtime scope. Assess their impact on the build pipeline separately. The generator combines [Cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html) with two [Cargo tree](https://doc.rust-lang.org/cargo/commands/cargo-tree.html) queries for `wasm32-unknown-unknown`. The standards build disables default features. The lockfiles do not cover system packages, compilers, globally installed build tools or GitHub Actions.

## Reproduce the inventories

Use a trusted checkout of the release commit. Follow the [Government Security Assurance Center](GOVERNMENT.md) instructions to authenticate the evidence ZIP and both archives first. Run these commands from the repository root with the ZIP and archives in that directory. After fetching locked crates, the generator works offline. Report timestamps use the commit time unless `SOURCE_DATE_EPOCH` is set.

```sh
cargo fetch --locked
python3 - <<'PY'
import hashlib, json, pathlib, subprocess, zipfile

version = json.loads(pathlib.Path("package.json").read_text())["version"]
with zipfile.ZipFile(f"fips-crypto-{version}-security-evidence.zip") as evidence:
    for profile, prefix in [("full", "fips-crypto"), ("standards", "fips-crypto-standards")]:
        archive = pathlib.Path(f"{prefix}-{version}.tgz")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        reports = json.loads(subprocess.check_output([
            "node", "scripts/security/inventory.mjs", version, profile, digest
        ]))
        for name, report in reports.items():
            if report != json.loads(evidence.read(f"{profile}/{name}")):
                raise SystemExit(f"Mismatch in {profile}/{name}")
        print(f"Matched {len(reports)} reports for {archive}")
PY
```

Investigate any mismatch before use. Check the release commit, lockfile bytes, Cargo version, timestamp setting and archive hashes. A matching inventory establishes consistency with the supplied inputs. Scan results and release provenance are separate evidence.
