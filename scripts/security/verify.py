"""Verify a release from a trusted checkout without extracting or running any downloaded code."""
import argparse
import base64
import gzip
import hashlib
import io
import itertools
import json
import re
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path

PROFILES = ("full", "standards")
MATRIX = frozenset(itertools.product(("chromium", "firefox", "webkit"),
                                     ("webpack", "vite", "esbuild"),
                                     ("metadata", "crypto", "bad-wasm", "rng-failure", "worker")))
INVENTORIES = ("sbom.cdx.json", "sbom.spdx.json", "cbom.cdx.json", "dependency-inventory.json")
REQUIRED = {"security-assurance.pdf", "build-provenance.json", "test-results.json",
            "interoperability-report.json", "malware-scan-report.json", "vulnerability-report.json",
            *(f"{profile}/{name}" for profile in PROFILES for name in INVENTORIES)}
LIMIT = 16 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checksums(files):
    return "".join(f"{sha(files[name])}  {name}\n" for name in sorted(files)).encode()


def names(version):
    return (f"fips-crypto-{version}.tgz", f"fips-crypto-standards-{version}.tgz",
            f"fips-crypto-{version}-security-evidence.zip")


def archive_info(data, version, profile):
    """Check the npm file policy and bind the report to the actual bytes."""
    require(len(data) <= LIMIT, "Oversized archive")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        raw = gz.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "Oversized tar contents")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for entry in archive:
            require(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not entry.sparse and
                    entry.name.startswith("package/"), "Unexpected tar entry")
            name = entry.name[len("package/"):]
            require(name not in files and len(files) < 256 and entry.size <= LIMIT and
                    re.fullmatch(r"(?:[a-z0-9_-]+/)*[a-zA-Z0-9_-]+(?:\.[a-z0-9]+)*", name),
                    f"Invalid or duplicate package path {name!r}")
            files[name] = archive.extractfile(entry).read()
    standard = profile == "standards"
    pkg = json.loads(files["package.json"])
    require(pkg["name"] == "fips-crypto" and pkg["version"] == version, "Wrong package name or version")
    require(pkg.get("fipsCryptoProfile") == ("standards" if standard else None), "Wrong package profile")
    require(not standard or pkg.get("private") is True, "Standards package must be private")
    for key in ("dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies",
                "bundleDependencies", "workspaces"):
        require(not pkg.get(key), "Unexpected dependency or workspace")
    require(not {"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare",
                 "prepublish", "dependencies"} & pkg.get("scripts", {}).keys(), "Installation hook")
    require(pkg.get("bin") == {"fips-crypto-verify-integrity": "./dist/verify-integrity.cjs"},
            "Unexpected executable")
    modules = {"index", "ml-kem", "ml-dsa", "slh-dsa", "auto", "providers", "node"}
    if not standard:
        modules.update(("bitcoin", "legacy"))
    require(set(pkg["exports"]) == {"."} | {"./" + m for m in modules - {"index"}}, "Unexpected exports")
    modules.update(("types", "bytes"))
    if not standard:
        modules.add("p2mr")
    expected = {f"dist/types/{m}.d.ts" for m in modules}
    if not standard:
        modules.add("wasm")
    expected.update(f"dist/{fmt}/{m}.js" for fmt in ("esm", "node-esm", "cjs") for m in modules)
    expected.update(f"dist/{target}/{file}" for target in ("pkg", "pkg-node")
                    for file in ("package.json", "LICENSE", "checksums.sha256", "fips_crypto_wasm.js"))
    wasm = "dist/pkg/fips_crypto_wasm_bg.wasm"
    expected.update(("dist/pkg/fips_crypto_wasm_bg.js", wasm, "dist/cjs/package.json",
                     "dist/verify-integrity.cjs", "package.json", "LICENSE", "README.md"))
    examples = {"browser-worker.mjs", "browser-worker-sign.mjs", "worker-shared.mjs", "providers.mjs"}
    if not standard:
        examples.update(("bitcoin-proposals.mjs", "commonjs-usage.cjs", "digital-signatures.mjs",
                         "hash-based-signatures.mjs", "key-encapsulation.mjs", "node-ml-dsa.mjs",
                         "node-ml-kem.mjs", "node-worker.mjs", "quantum-safe-wallet.mjs"))
    expected.update(f"examples/{file}" for file in examples)
    exempt = {name for name in files if re.fullmatch(r"(?:docs/)?[A-Z0-9-]+\.md", name)}
    require(set(files) - exempt == expected - exempt, f"Unexpected package contents: {set(files) ^ (expected | exempt)}")
    if standard:
        require(not any(re.search(r"bitcoin|legacy|wallet|p2mr|shrincs", f, re.I) for f in files),
                "Unexpected experimental or legacy files")
    info = {"name": names(version)[int(standard)], "sha256": sha(data), "size": len(data),
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
            "wasmSha256": sha(files[wasm]), "files": len(files)}
    return info, files


def contents(data):
    require(len(data) <= LIMIT, "Oversized evidence ZIP")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        require(len(entries) == len(REQUIRED) + 1 and
                {entry.orig_filename for entry in entries} == REQUIRED | {"SHA256SUMS"},
                "Missing, duplicate or unexpected evidence file")
        require(sum(e.file_size for e in entries) <= LIMIT, "Oversized evidence")
        require(all(stat.S_ISREG(e.external_attr >> 16) and e.compress_type == zipfile.ZIP_DEFLATED
                    for e in entries), "Invalid ZIP member type")
        files = {e.filename: archive.read(e) for e in entries}
    manifest = files.pop("SHA256SUMS")
    require(manifest == checksums(files), "Invalid evidence checksums or coverage")
    require(files.pop("security-assurance.pdf").startswith(b"%PDF-"), "Missing PDF header")
    return {name: json.loads(content) for name, content in files.items()}


def verify(bundle, full, standards, release=False):
    docs = contents(bundle)
    build = docs["build-provenance.json"]
    version = json.loads(Path("package.json").read_text())["version"]
    require(build["version"] == version and build["repository"] == "fzheng/fips-crypto", "Unexpected source")
    results = docs["test-results.json"]
    interop = docs["interoperability-report.json"]
    fixtures = json.loads(Path("tests/vectors/nist-keygen.json").read_bytes())["groups"]
    names_expected = sorted(group["variant"] for group in fixtures)
    require(len(set(names_expected)) == 18 and results["keygenFixtures"] ==
            sum(len(group["tests"]) for group in fixtures), "Wrong key generation fixtures")
    require(build["lockfiles"] == {name: sha(Path(name).read_bytes()) for name in
                                   ("Cargo.lock", "package-lock.json")}, "Wrong lockfiles")
    require(results["status"] == "passed" and results["vitest"] > 0, "Incomplete tests")
    for profile, package in zip(PROFILES, (full, standards)):
        info, _ = archive_info(package, version, profile)
        require(info == build["artifacts"][profile], f"Wrong {profile} package")
        def inventory(name):
            return docs[f"{profile}/{name}"]
        hashes = [inventory(n)["metadata"]["component"]["hashes"][0]["content"]
                  for n in ("sbom.cdx.json", "cbom.cdx.json")]
        hashes += [inventory("sbom.spdx.json")["packages"][0]["checksums"][0]["checksumValue"],
                   inventory("dependency-inventory.json")["sha256"], interop[profile]["sha256"],
                   results[profile]["sha256"]]
        require(set(hashes) == {info["sha256"]}, "Package digest mismatch in evidence")
        inv = inventory("dependency-inventory.json")
        assets = inventory("cbom.cdx.json")["components"]
        require(inv["profile"] == profile and inv["lockfileSha256"] == build["lockfiles"] and
                inv["runtimeNpmDependencies"] == [] and len(inv["components"]) > 0 and
                len(inv["components"]) == len(inventory("sbom.cdx.json")["components"]) ==
                len(inventory("sbom.spdx.json")["packages"]) - 1, "Inconsistent software inventories")
        require(sorted(a["name"] for a in assets if a["cryptoProperties"].get("oid")) == names_expected
                and len(assets) == (18 if profile == "standards" else 25), "Wrong cryptography inventory")
        rows = results[profile]["browser"]
        require(interop[profile]["status"] == results[profile]["packed"] == "passed" and
                sorted(interop[profile]["parameters"]) == names_expected and results[profile]["rust"] > 0 and
                len(rows) == len(MATRIX) and {(r["engine"], r["bundler"], r["scenario"]) for r in rows
                                              if r["passed"] > 0 and r["version"]} == MATRIX, "Incomplete matrix")
    if release:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        require(build["profile"] == "release" and not build["dirty"] and build["commit"] == commit and
                build["tag"] == "v" + version and build["rebuild"] == "matched" and build["runId"],
                "Expected complete release evidence from the checked-out commit")
        av = docs["malware-scan-report.json"]
        vulns = docs["vulnerability-report.json"]
        require(av["status"] == vulns["status"] == "passed" and av["detections"] == 0 and
                all(av["scannedFiles"][p] == build["artifacts"][p]["files"] + 1 for p in PROFILES) and
                vulns["npm"]["vulnerabilities"]["total"] == vulns["rustsec"]["findings"] ==
                vulns["osv"]["findings"] == 0 and vulns["osv"]["queries"] > 0, "Missing or failed scans")
    return build


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("bundle", "full", "standards"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--release", action="store_true", help="require tagged, scanned, rebuilt evidence for HEAD")
    args = parser.parse_args()
    for path in (args.bundle, args.full, args.standards):
        require(path.stat().st_size <= LIMIT, "File too large")
    build = verify(args.bundle.read_bytes(), args.full.read_bytes(), args.standards.read_bytes(), args.release)
    print(f"Verified {build['profile']} evidence consistency for {build['version']}. Check GitHub attestations separately.")
