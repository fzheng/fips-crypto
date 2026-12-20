"""Build, test and inventory both fips-crypto archives. Run from the repository root."""
import argparse
import io
import json
import os
import platform
import re
import tempfile
import zipfile
from pathlib import Path

from scans import advisories, malware, now, positive, read_json, run, zero
from verify import CHECKS, MATRIX, PROFILES, archive_info, checksums, names, require, sha, verify


def pack(root, dest):
    print("Building and packing both distributions", flush=True)
    env = dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={Path.home()}/.cargo=/cargo --remap-path-prefix={root}=/src")
    run("npm", "run", "build", cwd=root, env=env)
    run("npm", "pack", "--ignore-scripts", "--pack-destination", dest, "--silent", cwd=root)
    run("npm", "run", "build:standards", "--", dest, cwd=root)


def compare_build(packages):
    print("Repeating the builds with a clean checkout and npm ci", flush=True)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        run("git", "checkout-index", "--all", f"--prefix={root}/")
        run("npm", "ci", "--ignore-scripts", "--no-audit", cwd=root)
        pack(root, root)
        for name, package in packages.items():
            require((root / name).read_bytes() == package, f"Clean rebuild differs for {name}")


def browser_results(output):
    rows = []
    expected = set(MATRIX)
    for line in output.splitlines():
        if line.endswith(" checks passed"):
            engine, version, bundler, scenario, count, _, _ = line.split()
            expected.remove((engine, bundler, scenario))
            require(int(count) > 0, "Empty browser scenario")
            rows.append(dict(engine=engine, version=version, bundler=bundler, scenario=scenario, passed=int(count)))
    require(not expected, "Missing browser scenarios")
    return rows


def rust_passed(output):
    summaries = [line for line in output.splitlines() if line.startswith("test result:")]
    counts = [re.match(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line)
              for line in summaries]
    require(all(counts), "Incomplete Rust results")
    total = sum(int(match[1]) for match in counts)
    require(total > 0, "Missing Rust results")
    return total


def vitest_passed(report):
    require(report["success"] is True and positive(report["numPassedTests"]) and
            report["numPassedTests"] == report["numTotalTests"] and
            all(zero(report.get(k)) for k in ("numPendingTests", "numFailedTests", "numTodoTests")),
            "Incomplete Vitest results")
    return report["numPassedTests"]


def tests(archives, build):
    print("Running lint, coverage, evidence tests, integrity and benchmark smoke checks", flush=True)
    run("npm", "run", "lint")
    run("npm", "run", "test:security")
    run("npm", "run", "verify:integrity")
    run("npm", "run", "bench:compare", "--", "--smoke")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "vitest.json"
        run("npm", "run", "test:coverage", "--", "--reporter=json", f"--outputFile={report}")
        vitest = vitest_passed(read_json(report.read_bytes()))
    result = dict(status="passed", vitest=vitest, skipped=0, checks=CHECKS)
    interop = {"node": build["tools"]["node"], "openssl": build["tools"]["openssl"]}
    vectors = json.loads(Path("tests/vectors/nist-keygen.json").read_bytes())
    expected = sorted(group["variant"] for group in vectors["groups"])
    result["keygenFixtures"] = sum(len(group["tests"]) for group in vectors["groups"])
    for profile, (archive, _) in archives.items():
        print(f"Running {profile} Rust, packaged API and OpenSSL tests", flush=True)
        flags = [] if profile == "full" else ["--no-default-features"]
        rust = run("cargo", "test", "--locked", "--release", *flags)
        count = rust_passed(rust)
        args = ["test:pack", "--", archive, "--interop"] if profile == "full" else ["test:standards", "--", archive]
        output = run("npm", "run", *args)
        params = sorted(re.findall(r"^Checking ((?:ML|SLH)-\S+)$", output, re.M))
        require(len(params) == 18 and params == expected and "passed interoperability checks." in output,
                "Incomplete installed-package interoperability suite")
        digest = build["artifacts"][profile]["sha256"]
        interop[profile] = dict(sha256=digest, parameters=params, status="passed")
        print(f"Testing the {profile} browser and worker builds", flush=True)
        browser = browser_results(run("npm", "run", "test:browser", "--", archive))
        for runtime in ([], ["--browser"]):
            run("npm", "run", "bench:cold", "--", "--smoke", *runtime, archive)
        result[profile] = dict(sha256=digest, rust=count, packed="passed", browser=browser)
    return result, interop


def bundle(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in sorted({**files, "SHA256SUMS": checksums(files)}.items()):
            entry = zipfile.ZipInfo(name)
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def source(release, rebuild):
    pkg = json.loads(Path("package.json").read_bytes())
    version = pkg["version"]
    require(pkg["name"] == "fips-crypto" and re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.-]+)?", version),
            "Invalid release identity")
    head = run("git", "rev-parse", "HEAD")
    dirty = bool(run("git", "status", "--porcelain"))
    require(not (release or rebuild) or not dirty, "A clean checkout is required to compare builds")
    env = os.environ
    repo = "fzheng/fips-crypto"
    if release:
        require(env.get("GITHUB_REPOSITORY") == repo and env.get("GITHUB_REF") == f"refs/tags/v{version}"
                and env.get("GITHUB_SHA") == head and env.get("GITHUB_RUN_ID", "").isdigit() and
                env.get("GITHUB_WORKFLOW_REF") == f"{repo}/.github/workflows/publish.yml@refs/tags/v{version}",
                "Release evidence requires the matching Publish tag workflow")
    return dict(version=version, repository=repo, profile="release" if release else "local",
                commit=head, dirty=dirty, tag="v" + version if release else None,
                runId=env.get("GITHUB_RUN_ID") if release else None, artifacts={}, rebuild="not_run",
                tools={"node": run("node", "--version"), "openssl": run("node", "-p", "process.versions.openssl"),
                       "npm": run("npm", "--version"), "rustc": run("rustc", "--version"),
                       "wasmPack": run("wasm-pack", "--version"), "os": platform.system(),
                       "architecture": platform.machine()},
                lockfiles={name: sha(Path(name).read_bytes()) for name in ("Cargo.lock", "package-lock.json")})


def generate(args):
    from report import render
    rebuild = args.release or args.rebuild
    build = source(args.release, rebuild)
    version = build["version"]
    full, standards, zip_name = names(version)
    dest = args.out.resolve()
    require(not dest.exists() or not any(dest.iterdir()), "Choose a new or empty output directory")
    run("cargo", "fetch", "--locked")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        pack(Path.cwd(), stage)
        packages = {name: (stage / name).read_bytes() for name in (full, standards)}
        archives, docs = {}, {}
        for profile, (name, data) in zip(PROFILES, packages.items()):
            info, files = archive_info(data, version, profile)
            build["artifacts"][profile] = info
            archives[profile] = (stage / name, files)
            inventory = read_json(run("node", "scripts/security/inventory.mjs", version, profile, info["sha256"]))
            docs.update({f"{profile}/{key}": value for key, value in inventory.items()})
        if rebuild:
            compare_build(packages)
            build["rebuild"] = "matched"
        skipped = {"status": "not_run", "reason": "Optional check omitted for local run"}
        docs["vulnerability-report.json"] = advisories() if args.release or args.advisories else skipped
        docs["malware-scan-report.json"] = malware(archives) if args.release or args.malware else skipped
        docs["test-results.json"], docs["interoperability-report.json"] = tests(archives, build)
        for name, data in packages.items():
            require((stage / name).read_bytes() == data, "Tested archive changed")
    if rebuild:
        require(not run("git", "status", "--porcelain") and run("git", "rev-parse", "HEAD") == build["commit"],
                "Working tree changed during checks")
    build["generatedAt"] = now()
    docs["build-provenance.json"] = build
    files = {name: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode() for name, value in docs.items()}
    files["security-assurance.pdf"] = render(docs)
    evidence = bundle(files)
    verify(evidence, packages[full], packages[standards], args.release)
    packages[zip_name] = evidence
    dest.mkdir(exist_ok=True, parents=True)
    for name, data in {**packages, "SHA256SUMS": checksums(packages)}.items():
        with (dest / name).open("xb") as out:
            out.write(data)
    print(f"Verified {build['profile']} evidence in {dest}")
    print(checksums(packages).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("security-evidence"))
    parser.add_argument("--rebuild", action="store_true", help="require identical clean rebuilds")
    parser.add_argument("--advisories", action="store_true", help="query npm, RustSec and OSV for public dependencies")
    parser.add_argument("--malware", action="store_true", help="require ClamAV scans with fresh signatures")
    parser.add_argument("--release", action="store_true", help="require every check and the matching GitHub tag run")
    generate(parser.parse_args())
