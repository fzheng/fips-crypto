"""Release checks. Report only successful, complete scans. Keep diagnostic logs local."""
import json
import re
import subprocess
import time
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run(*args, cwd=None, env=None):
    result = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE)
    if result.returncode:
        print(result.stdout[-3000:])
        result.check_returncode()
    return result.stdout.strip()


def osv_queries():
    npm = json.loads(Path("package-lock.json").read_text())["packages"]
    packages = {("npm", p.get("name", key.split("node_modules/")[-1]), p["version"])
                for key, p in npm.items() if key}
    cargo = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    packages.update(("crates.io", p["name"], p["version"]) for p in cargo if "source" in p)
    return [{"package": {"ecosystem": eco, "name": name}, "version": version}
            for eco, name, version in sorted(packages)]


OSV = "https://api.osv.dev/v1/querybatch"


def query_osv(queries):
    request = urllib.request.Request(OSV, json.dumps({"queries": queries}).encode(),
                                     {"Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)["results"]
        except urllib.error.URLError:
            if attempt == 2:
                raise
            time.sleep(3 * (attempt + 1))


def check_osv(queries, query=query_osv):
    if not queries:
        raise ValueError("Empty OSV input")
    for i in range(0, len(queries), 250):
        batch = queries[i:i + 250]
        results = query(batch)
        if not isinstance(results, list) or len(results) != len(batch):
            raise ValueError("Incomplete OSV response")
        for package, item in zip(batch, results):
            # Unaffected queries return {}. Reject errors, pagination and unknown fields.
            if item != {} and item != {"vulns": []}:
                raise ValueError(f"OSV finding or incomplete check for {package}: {item}")
    return {"endpoint": OSV, "queries": len(queries), "findings": 0}


def advisories():
    print("Checking public package names and versions against npm, RustSec and OSV", flush=True)
    npm = json.loads(run("npm", "audit", "--json", "--include=dev", "--include=optional",
                         "--audit-level=low", "--registry=https://registry.npmjs.org/"))
    rust = json.loads(run("cargo", "audit", "--json"))
    if (npm.get("error") or npm["metadata"]["vulnerabilities"]["total"] != 0 or
            npm["vulnerabilities"] or npm["metadata"]["dependencies"]["dev"] < 1 or
            rust["vulnerabilities"]["count"] != 0 or rust["vulnerabilities"]["found"] or
            rust["settings"]["ignore"] or rust["database"]["advisory-count"] < 1 or
            rust["lockfile"]["dependency-count"] < 1):
        raise ValueError("Vulnerable or incomplete dependency scan")
    osv = check_osv(osv_queries())
    return {"status": "passed", "checkedAt": now(), "scope": "npm and Cargo lockfiles including development tools",
            "npm": {"version": run("npm", "--version"), **npm["metadata"]},
            "rustsec": {"version": run("cargo", "audit", "--version"), "database": rust["database"],
                        "lockfile": rust["lockfile"], "findings": 0,
                        "warnings": {key: len(items) for key, items in rust["warnings"].items()}},
            "osv": osv}


def malware(archives):
    print("Checking both npm archives and all unpacked files with ClamAV", flush=True)
    version = run("clamscan", "--version")
    if not re.fullmatch(r"ClamAV [^/]+/\d+/.+", version):
        raise ValueError("ClamAV engine or database version missing")
    # Require a dated daily signature database, limit its age independently of freshclam.
    date = datetime.strptime(version.split("/")[-1].strip(), "%a %b %d %H:%M:%S %Y")
    if not -3600 <= (datetime.now() - date).total_seconds() <= 72 * 3600:
        raise ValueError("ClamAV signatures missing, stale or dated in the future")
    counts = {}
    with TemporaryDirectory() as directory:
        for name, (path, files) in archives.items():
            folder = Path(directory) / name
            # Use numeric names so archive paths can never write outside this directory.
            folder.mkdir()
            for i, data in enumerate(files.values()):
                (folder / str(i)).write_bytes(data)
            summary = run("clamscan", "--recursive", "--infected", "--alert-exceeds-max=yes",
                          "--fail-if-cvd-older-than=3", str(folder), str(path))
            match = re.search(r"Scanned files:\s*(\d+)", summary)
            if (not match or int(match[1]) != len(files) + 1 or
                    not re.search(r"Infected files:\s*0\b", summary) or
                    re.search(r"Total errors:\s*[1-9]", summary)):
                raise ValueError("Incomplete ClamAV scan")
            counts[name] = int(match[1])
    return {"status": "passed", "checkedAt": now(), "scanner": version, "scannedFiles": counts,
            "scope": "Both tarballs and all regular files inside them", "detections": 0}
