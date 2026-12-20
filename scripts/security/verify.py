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
import tomllib
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

from scans import OSV, clean_npm, osv_queries, positive, read_json, zero

PROFILES = ("full", "standards")
CHECKS = ["lint", "test:security", "verify:integrity", "bench:compare --smoke", "test:coverage",
          "bench:cold --smoke", "bench:cold --smoke --browser"]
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
    require(profile in PROFILES, "Unknown package profile")
    require(len(data) <= LIMIT, "Oversized archive")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        raw = gz.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "Oversized tar contents")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for entry in archive:
            require(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and entry.sparse is None and
                    entry.name.startswith("package/"), "Unexpected tar entry")
            name = entry.name[len("package/"):]
            require(name not in files and len(files) < 256 and 0 < entry.size <= LIMIT and
                    re.fullmatch(r"(?:[a-z0-9_-]+/)*[a-zA-Z0-9_-]+(?:\.[a-z0-9]+)*", name),
                    f"Invalid or duplicate package path {name!r}")
            files[name] = archive.extractfile(entry).read()
        # Do not silently skip concatenated tar streams or an incomplete end marker.
        tail = raw[archive.offset:]
        require(len(tail) >= 1024 and not any(tail), "Unexpected tar ending")
    standard = profile == "standards"
    pkg = read_json(files["package.json"])
    source = read_json(Path("package.json").read_bytes())
    require(pkg["name"] == "fips-crypto" and pkg["version"] == version, "Wrong package name or version")
    require(pkg.get("fipsCryptoProfile") == ("standards" if standard else None), "Wrong package profile")
    require(pkg.get("private", False) is standard, "Wrong package publication policy")
    for key in ("dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies",
                "bundleDependencies", "workspaces"):
        require(not pkg.get(key), "Unexpected dependency or workspace")
    require(not {"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare",
                 "prepublish", "predependencies", "dependencies", "postdependencies",
                 "prepack", "postpack", "prepublishOnly", "publish", "postpublish"}
            & pkg.get("scripts", {}).keys(), "Unexpected lifecycle hook")
    if standard:
        require("scripts" not in pkg and "devDependencies" not in pkg, "Unexpected standards-only tooling")
    else:
        require(pkg["scripts"] == source["scripts"] and pkg["devDependencies"] == source["devDependencies"],
                "Unexpected development tooling")
    require(all(pkg.get(key) == source.get(key) for key in ("type", "main", "module", "types")) and
            not {"imports", "browser", "publishConfig", "directories"} & pkg.keys(), "Unexpected package routing")
    require(pkg.get("bin") == {"fips-crypto-verify-integrity": "./dist/verify-integrity.cjs"},
            "Unexpected executable")
    modules = {"index", "ml-kem", "ml-dsa", "slh-dsa", "auto", "providers", "node"}
    if not standard:
        modules.update(("bitcoin", "legacy", "testing"))
    require(set(pkg["exports"]) == {"."} | {"./" + m for m in modules - {"index"}}, "Unexpected exports")
    # The order of nested conditional exports affects Node and bundler resolution.
    require(all(json.dumps(target) == json.dumps(source["exports"][key])
                for key, target in pkg["exports"].items()), "Changed export targets")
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
        require(not any(re.search(r"bitcoin|legacy|wallet|p2mr|shrincs|testing", f, re.I) for f in files),
                "Unexpected experimental, legacy or test-only files")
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
    return {name: read_json(content) for name, content in files.items()}


def locked_components():
    """Keep all lockfile placements, even if two have identical names and versions."""
    npm = read_json(Path("package-lock.json").read_bytes())["packages"]
    cargo = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    components = Counter()
    for path, item in npm.items():
        if path:
            name = item.get("name", path.split("node_modules/")[-1])
            digest = base64.b64decode(item["integrity"].removeprefix("sha512-"), validate=True).hex()
            components[name, item["version"], "SHA512", digest] += 1
    for item in cargo:
        components[item["name"], item["version"], "SHA256" if "checksum" in item else None, item.get("checksum")] += 1
    return components


def check_components(inv, cdx, spdx, locked):
    """Compare each BOM to independent lockfile inputs, including checksum algorithms."""
    def digest(items, algorithm, value):
        if not items:
            return None, None
        require(len(items) == 1, "Unexpected component digest count")
        return items[0][algorithm].replace("-", ""), items[0][value]

    dep_rows = Counter((c["name"], c["version"], "SHA512" if "sha512" in c else "SHA256" if "sha256" in c else None,
                        c.get("sha512", c.get("sha256"))) for c in inv["components"])
    cdx_rows = Counter((c["name"], c["version"], *digest(c.get("hashes"), "alg", "content"))
                       for c in cdx["components"])
    spdx_rows = Counter((c["name"], c["versionInfo"], *digest(c.get("checksums"), "algorithm", "checksumValue"))
                        for c in spdx["packages"][1:])
    require(locked == dep_rows == cdx_rows == spdx_rows, "Component versions or digests differ from lockfiles")


def check_scans(docs, build):
    av = docs["malware-scan-report.json"]
    vulns = docs["vulnerability-report.json"]
    generated = datetime.fromisoformat(build["generatedAt"])
    require(generated.utcoffset() is not None, "Missing build timezone")
    for report in (av, vulns):
        if report["status"] == "not_run":
            require(build["profile"] == "local" and report.get("reason"), "Missing required scan")
        else:
            require(report["status"] == "passed" and report.get("scope") and
                    datetime.fromisoformat(report["checkedAt"]) <= generated, "Invalid scan result or timestamp")
    if av["status"] == "passed":
        require(zero(av["detections"]) and re.fullmatch(r"ClamAV [^/]+/\d+/.+", av["scanner"]) and
                av["scannedFiles"] == {p: build["artifacts"][p]["files"] + 1 for p in PROFILES},
                "Incomplete malware report")
    if vulns["status"] == "passed":
        npm, rust, osv = (vulns[key] for key in ("npm", "rustsec", "osv"))
        require(clean_npm(npm) and npm["version"] == build["tools"]["npm"] and
                zero(rust["findings"]) and rust["version"] and positive(rust["database"]["advisory-count"]) and
                rust["lockfile"]["dependency-count"] == len(tomllib.loads(Path("Cargo.lock").read_text())["package"]) and
                osv["endpoint"] == OSV and zero(osv["findings"]) and osv["queries"] == len(osv_queries()) > 0,
                "Incomplete advisory report")


def verify(bundle, full, standards, release=False):
    docs = contents(bundle)
    build = docs["build-provenance.json"]
    version = json.loads(Path("package.json").read_text())["version"]
    require(build["version"] == version and build["repository"] == "fzheng/fips-crypto", "Unexpected source")
    require(build["profile"] in ("release", "local") and set(build["artifacts"]) == set(PROFILES)
            and re.fullmatch(r"[a-f0-9]{40}", build["commit"]), "Unexpected build identity")
    results = docs["test-results.json"]
    interop = docs["interoperability-report.json"]
    fixtures = json.loads(Path("tests/vectors/nist-keygen.json").read_bytes())["groups"]
    names_expected = sorted(group["variant"] for group in fixtures)
    require(len(set(names_expected)) == 18 and results["keygenFixtures"] ==
            sum(len(group["tests"]) for group in fixtures), "Wrong key generation fixtures")
    require(build["lockfiles"] == {name: sha(Path(name).read_bytes()) for name in
                                   ("Cargo.lock", "package-lock.json")}, "Wrong lockfiles")
    require(results["status"] == "passed" and positive(results["vitest"]) and zero(results["skipped"]) and
            results["checks"] == CHECKS, "Incomplete tests")
    require(all(interop[tool] and interop[tool] == build["tools"][tool] for tool in ("node", "openssl")),
            "Mismatched interoperability environment")
    locked = locked_components()
    for profile, package in zip(PROFILES, (full, standards)):
        info, _ = archive_info(package, version, profile)
        require(info == build["artifacts"][profile], f"Wrong {profile} package")
        def inventory(name):
            return docs[f"{profile}/{name}"]
        cdx, spdx, cbom, inv = map(inventory, INVENTORIES)
        digest = info["sha256"]
        require(digest == inv["sha256"] == interop[profile]["sha256"] == results[profile]["sha256"],
                "Package digest mismatch in evidence")
        require(inv["profile"] == inv["role"] == profile and inv["version"] == version and
                inv["name"] == "fips-crypto" and inv["lockfileSha256"] == build["lockfiles"] and
                inv["runtimeNpmDependencies"] == [], "Wrong dependency inventory")
        for bom in (cdx, cbom):
            root = bom["metadata"]["component"]
            require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6" and
                    root["name"] == inv["name"] and root["version"] == version and root["purl"] == inv["purl"] and
                    root["hashes"] == [{"alg": "SHA-256", "content": digest}], "Wrong CycloneDX profile or digest")
        root = spdx["packages"][0]
        require(spdx["spdxVersion"] == "SPDX-2.3" and root["name"] == inv["name"] and
                root["versionInfo"] == version and root["comment"] == profile and
                root["checksums"] == [{"algorithm": "SHA256", "checksumValue": digest}], "Wrong SPDX package")
        check_components(inv, cdx, spdx, locked)
        assets = cbom["components"]
        extras = [] if profile == "standards" else sorted(["SHRINCS", "P2MR", "legacy-ML-DSA-44", "legacy-ML-DSA-87",
                                                           "legacy-ML-KEM-512", "legacy-ML-KEM-768", "legacy-ML-KEM-1024"])
        require(sorted(a["name"] for a in assets if a["cryptoProperties"].get("oid")) == names_expected and
                sorted(a["name"] for a in assets if not a["cryptoProperties"].get("oid")) == extras and
                len({a["cryptoProperties"]["oid"] for a in assets if a["cryptoProperties"].get("oid")}) == 18 and
                all(a["cryptoProperties"]["algorithmProperties"]["certificationLevel"] == ["none"] for a in assets),
                "Wrong cryptography inventory")
        rows = results[profile]["browser"]
        require(interop[profile]["status"] == results[profile]["packed"] == "passed" and
                sorted(interop[profile]["parameters"]) == names_expected and positive(results[profile]["rust"]) and
                len(rows) == len(MATRIX) and {(r["engine"], r["bundler"], r["scenario"]) for r in rows
                                              if positive(r["passed"]) and r["version"]} == MATRIX, "Incomplete matrix")
    if release or build["profile"] == "release":
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        require(build["profile"] == "release" and build["dirty"] is False and build["commit"] == commit and
                build["tag"] == "v" + version and build["rebuild"] == "matched" and
                isinstance(build["runId"], str) and re.fullmatch(r"[1-9][0-9]*", build["runId"]),
                "Expected complete release evidence from the checked-out commit")
    check_scans(docs, build)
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
