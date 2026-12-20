"""Verify npm's public copy of an already published release. Never publish or run package code."""
import argparse
import base64
import hashlib
import http.client
import re
import ssl
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from scans import read_json
from verify import LIMIT, archive_info, names, require

HOST = "registry.npmjs.org"
REGISTRY = f"https://{HOST}/"
PACKAGE = "fips-crypto"
REPOSITORY = "https://github.com/fzheng/fips-crypto"
PROVENANCE = "https://slsa.dev/provenance/v1"


class Pending(Exception):
    """Only propagation delays and transient transport failures are retried."""


def transient(status):
    return status in (404, 408, 429) or 500 <= status < 600


def metadata():
    # The package-level document contains the README. The abbreviated
    # installation response and the per-version endpoint can omit it.
    conn = http.client.HTTPSConnection(HOST, timeout=20)
    try:
        conn.request("GET", "/" + PACKAGE, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
        response = conn.getresponse()
        if transient(response.status):
            raise Pending(f"Registry metadata returned HTTP {response.status}")
        require(response.status == 200, f"Unexpected registry response HTTP {response.status}")
        data = response.read(LIMIT + 1)
        require(len(data) <= LIMIT, "Oversized registry metadata")
        return read_json(data)
    except ssl.SSLCertVerificationError:
        raise
    except (OSError, http.client.HTTPException) as error:
        raise Pending(f"Registry connection failed ({type(error).__name__})") from error
    finally:
        conn.close()


def check_metadata(doc, version, integrity, readme, *, allow_older=False):
    require(doc["name"] == PACKAGE, "Wrong registry package")
    package = doc.get("versions", {}).get(version)
    if package is None:
        raise Pending("Version missing from npm")
    require(package["name"] == PACKAGE and package["version"] == version, "Wrong published identity")
    dist = package["dist"]
    url = f"{REGISTRY}{PACKAGE}/-/{names(version)[0]}"
    require(dist["tarball"] == url and dist["integrity"] == integrity, "Published URL or integrity mismatch")
    if not dist.get("signatures") or not dist.get("attestations"):
        raise Pending("Registry signature or provenance missing")
    require(dist["attestations"]["url"] == f"{REGISTRY}-/npm/v1/attestations/{PACKAGE}@{version}",
            "Unexpected attestation URL")
    # npm exposes only the README for latest. Manual checks may target a
    # superseded release, but a lagging dist-tag must still trigger retries.
    latest = doc.get("dist-tags", {}).get("latest")
    if latest == version:
        if doc.get("readme") != readme:
            raise Pending("Registry README is missing or stale")
        print("Registry README matches the tagged README.", flush=True)
    elif "-" in version:
        print("Non-latest prerelease. Checking its archived and installed READMEs only.", flush=True)
    elif (allow_older and latest in doc["versions"] and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", latest)
          and tuple(map(int, latest.split("."))) > tuple(map(int, version.split(".")))):
        print(f"Registry README belongs to newer release {latest}. Checking archived and installed READMEs only.",
              flush=True)
    else:
        raise Pending("npm latest still points to another version")


def npm(directory, *args):
    command = ["npm", *args, "--json", "--ignore-scripts", "--registry=" + REGISTRY,
               "--cache=" + str(directory / "cache"), "--fetch-retries=0", "--fetch-timeout=20000"]
    try:
        result = subprocess.run(command, cwd=directory, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired as error:
        raise Pending(f"npm {args[0]} timed out") from error
    if result.returncode:
        # Never retry an integrity or signature failure. Avoid copying
        # arbitrary registry responses into GitHub Actions logs.
        if args[0] == "audit" and result.stdout:
            report = read_json(result.stdout)
            if report.get("invalid"):
                raise ValueError("npm rejected the registry signature or attestation")
            if report.get("invalid") == [] and report.get("missing"):
                raise Pending("npm signature is not available yet")
        match = re.search(rb"^npm (?:error|ERR!) code ([A-Z0-9_]+)$", result.stderr, re.M)
        code = match[1].decode() if match else "UNKNOWN"
        if (code in {"ETARGET", "ENOTFOUND", "ECONNRESET", "ECONNREFUSED", "ETIMEDOUT",
                     "EAI_AGAIN", "EPIPE", "ESOCKETTIMEDOUT", "FETCH_ERROR"} or
                (re.fullmatch(r"E[0-9]{3}", code) and transient(int(code[1:])))):
            raise Pending(f"npm {args[0]} returned {code}")
        raise ValueError(f"npm {args[0]} failed ({code}). Check package integrity and signatures.")
    return result.stdout


def check_provenance(report, version, commit, archive):
    require(report["invalid"] == [] and report["missing"] == [], "Invalid or missing registry signatures")
    if not report["verified"]:
        raise Pending("npm has no verified attestation yet")
    require(len(report["verified"]) == 1, "Expected one verified npm package")
    entry = report["verified"][0]
    require(entry["name"] == PACKAGE and entry["version"] == version and entry["registry"] == REGISTRY,
            "Unexpected npm signature subject")
    # Inspect only the bundles returned by npm after signature verification.
    bundles = [item["bundle"] for item in entry["attestationBundles"] if item["predicateType"] == PROVENANCE]
    if not bundles:
        raise Pending("npm provenance is not available yet")
    require(len(bundles) == 1, "Expected one npm provenance statement")
    bundle = bundles[0]
    statement = read_json(base64.b64decode(bundle["dsseEnvelope"]["payload"], validate=True))
    require(statement["predicateType"] == PROVENANCE and statement["subject"] == [
        {"name": f"pkg:npm/{PACKAGE}@{version}", "digest": {"sha512": hashlib.sha512(archive).hexdigest()}}
    ], "Provenance does not describe the tested package")
    build = statement["predicate"]["buildDefinition"]
    ref = "refs/tags/v" + version
    workflow = build["externalParameters"]["workflow"]
    require(workflow["repository"] == REPOSITORY and workflow["ref"] == ref and
            workflow["path"] == ".github/workflows/publish.yml", "Unexpected npm provenance workflow")
    require(any(item.get("uri") == f"git+{REPOSITORY}@{ref}" and item.get("digest", {}).get("gitCommit") == commit
                for item in build["resolvedDependencies"]), "Unexpected npm provenance commit")


def check_install(folder, version, info, files):
    packages = read_json((folder / "package-lock.json").read_bytes())["packages"]
    location = "node_modules/" + PACKAGE
    require(set(packages) == {"", location}, "Unexpected runtime dependencies")
    installed = packages[location]
    require(installed["version"] == version and installed["integrity"] == info["integrity"] and
            installed["resolved"] == f"{REGISTRY}{PACKAGE}/-/{info['name']}", "Installed lockfile mismatch")
    root = folder / location
    require(root.is_dir() and not root.is_symlink(), "Unexpected installation location")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_symlink() or not p.is_dir()}
    require(actual == set(files), "Unexpected installed file set")
    for name, expected in files.items():
        path = root / name
        require(not path.is_symlink() and path.is_file() and path.read_bytes() == expected,
                f"Installed file differs from tested archive: {name}")


def check_public_copy(version, commit, archive, info, files, *, allow_older=False):
    check_metadata(metadata(), version, info["integrity"], files["README.md"].decode("utf-8"),
                   allow_older=allow_older)
    spec = f"{PACKAGE}@{version}"
    # Start each retry with a clean consumer and cache. Use the normal npm
    # download path so a cached tarball 404 cannot be mistaken for success.
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        (folder / "package.json").write_text('{"name":"release-check","private":true,"version":"1.0.0"}')
        npm(folder, "pack", spec)
        require((folder / info["name"]).read_bytes() == archive, "Downloaded tarball differs from tested archive")
        npm(folder, "install", "--save-exact", "--no-fund", "--no-audit", spec)
        check_install(folder, version, info, files)
        report = read_json(npm(folder, "audit", "signatures", "--include-attestations"))
        check_provenance(report, version, commit, archive)


def wait_for_npm(check, timeout=25 * 60, interval=30):
    deadline = time.monotonic() + timeout
    attempt = 0
    while True:
        attempt += 1
        try:
            check()
            return
        except Pending as error:
            if time.monotonic() + interval > deadline:
                raise TimeoutError(f"npm verification timed out after {attempt} attempts. Last check: {error}") from error
            print(f"Attempt {attempt}: {error}. Retrying in {interval}s.", flush=True)
            time.sleep(interval)


def verify(tag, commit, directory, *, allow_older=False):
    version = read_json(Path("package.json").read_bytes())["version"]
    require(tag == "v" + version and re.fullmatch(r"v\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?", tag),
            "Tag and checkout version must match")
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "Expected a full release commit SHA")
    archive = (directory / names(version)[0]).read_bytes()
    info, files = archive_info(archive, version, "full")
    require(files["README.md"] == Path("README.md").read_bytes(), "Tested README differs from tagged source")
    wait_for_npm(lambda: check_public_copy(version, commit, archive, info, files, allow_older=allow_older))
    print(f"Verified {PACKAGE}@{version}, README, clean install and npm provenance for {commit}.")
    print(f"SHA-256 {info['sha256']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("directory", type=Path, help="directory containing the tested release archive")
    parser.add_argument("--allow-older", action="store_true",
                        help="Allow a newer stable latest tag when manually checking a previous release")
    args = parser.parse_args()
    try:
        verify(args.tag, args.commit, args.directory, allow_older=args.allow_older)
    except Exception:
        print("Post-release check failed. Investigate before retrying. Re-run only failed jobs, never republish.",
              flush=True)
        raise
