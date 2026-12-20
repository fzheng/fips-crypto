"""Offline tests for evidence collection, archive policy and scanner failure handling."""
import hashlib
import io
import itertools
import json
import os
import subprocess
import tarfile
import tomllib
import unittest
import zipfile
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import evidence
import scans
import verify

VERSION = json.loads(Path("package.json").read_bytes())["version"]
NPM_COUNTS = dict.fromkeys(("info", "low", "moderate", "high", "critical", "total"), 0)


class EvidenceZip(unittest.TestCase):
    def setUp(self):
        self.files = dict.fromkeys(verify.REQUIRED, b"{}")
        self.files["security-assurance.pdf"] = b"%PDF-1.4\n"

    def test_round_trip_and_manifest(self):
        bundle = evidence.bundle(self.files)
        self.assertEqual(bundle, evidence.bundle(dict(reversed(self.files.items()))))
        self.assertEqual(verify.contents(bundle), dict.fromkeys(verify.REQUIRED - {"security-assurance.pdf"}, {}))
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            expected = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                               for name, data in sorted(self.files.items()))
            self.assertEqual(archive.read("SHA256SUMS").decode(), expected)

    def test_invalid_members_and_header(self):
        for name in ("../unexpected", "extra.json", None):
            files = self.files.copy()
            if name:
                files[name] = b"{}"
            else:
                files.pop("build-provenance.json")
            with self.subTest(name=name), self.assertRaises(ValueError):
                verify.contents(evidence.bundle(files))
        self.files["security-assurance.pdf"] = b"invalid"
        with self.assertRaisesRegex(ValueError, "PDF"):
            verify.contents(evidence.bundle(self.files))

    def test_ambiguous_json_is_rejected_even_with_matching_manifest(self):
        for record in (b'{"scan":{"status":"failed","status":"passed"}}', b'{"total":NaN}', b'{"total":Infinity}'):
            self.files["test-results.json"] = record
            with self.subTest(record=record), self.assertRaises(ValueError):
                verify.contents(evidence.bundle(self.files))

    def test_duplicate_tamper_and_symlink(self):
        for change in ("duplicate", "tamper", "symlink", "incomplete manifest"):
            buf = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(evidence.bundle(self.files))) as src, zipfile.ZipFile(buf, "w") as dst:
                for entry in src.infolist():
                    data = src.read(entry)
                    if entry.filename == "test-results.json":
                        if change == "duplicate":
                            dst.writestr(entry, data)
                            with self.assertWarns(UserWarning):
                                dst.writestr(entry, data)
                            continue
                        if change == "tamper":
                            data = b'{"changed":true}'
                        if change == "symlink":
                            entry.external_attr = 0o120777 << 16
                    if entry.filename == "SHA256SUMS" and change == "incomplete manifest":
                        data = data.split(b"\n", 1)[1]
                    dst.writestr(entry, data)
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify.contents(buf.getvalue())

    def test_limits_apply_to_compressed_and_uncompressed_bytes(self):
        self.files["test-results.json"] = b" " * 20000 + b"{}"
        bundle = evidence.bundle(self.files)
        for maximum in (len(bundle) - 1, len(bundle) + 1):
            with patch.object(verify, "LIMIT", maximum), self.assertRaisesRegex(ValueError, "Oversized"):
                verify.contents(bundle)

    def test_cross_report_bindings_and_release_gates(self):
        # Isolate cross-checks from archive parsing. Use the real inventory
        # generator and two different archive hashes so a profile swap fails.
        groups = json.loads(Path("tests/vectors/nist-keygen.json").read_bytes())["groups"]
        build = dict(version=VERSION, repository="fzheng/fips-crypto", artifacts={}, profile="release",
                     dirty=False, commit="a" * 40, tag="v" + VERSION, runId="123", rebuild="matched",
                     lockfiles={n: verify.sha(Path(n).read_bytes()) for n in ("Cargo.lock", "package-lock.json")})
        build.update(generatedAt=scans.now(), tools=dict(node="v26", npm="12", openssl="4"))
        tests = dict(status="passed", vitest=1, skipped=0, checks=verify.CHECKS,
                     keygenFixtures=sum(len(g["tests"]) for g in groups))
        interop = dict(node="v26", openssl="4")
        scan = dict(status="passed", checkedAt=build["generatedAt"], scope="test")
        av = dict(**scan, scanner="ClamAV 1.4.0/12345/Sat Dec 19 01:27:06 2026",
                  detections=0, scannedFiles={"full": 3, "standards": 2})
        rust_count = len(tomllib.loads(Path("Cargo.lock").read_text())["package"])
        vulns = dict(**scan, npm=dict(version="12", dependencies={"dev": 1}, vulnerabilities=NPM_COUNTS.copy()),
                     rustsec=dict(findings=0, version="0.22.2", database={"advisory-count": 1},
                                  lockfile={"dependency-count": rust_count}),
                     osv=dict(endpoint=scans.OSV, queries=len(scans.osv_queries()), findings=0))
        docs = {"build-provenance.json": build, "test-results.json": tests, "interoperability-report.json": interop,
                "malware-scan-report.json": av, "vulnerability-report.json": vulns}
        for profile in verify.PROFILES:
            digest = verify.sha(profile.encode())
            build["artifacts"][profile] = dict(sha256=digest, files=av["scannedFiles"][profile] - 1)
            tests[profile] = dict(sha256=digest, packed="passed", rust=1, browser=[
                dict(engine=e, bundler=b, scenario=s, version="1", passed=1) for e, b, s in verify.MATRIX])
            interop[profile] = dict(sha256=digest, status="passed", parameters=[g["variant"] for g in groups])
            reports = json.loads(subprocess.check_output(
                ["node", "scripts/security/inventory.mjs", VERSION, profile, digest]))
            docs.update({f"{profile}/{name}": report for name, report in reports.items()})

        self.enterContext(patch.object(verify, "contents", return_value=docs))
        self.enterContext(patch.object(verify, "archive_info", side_effect=lambda data, *_: (data, {})))
        self.enterContext(patch.object(subprocess, "check_output", return_value=build["commit"]))
        args = (b"", build["artifacts"]["full"], build["artifacts"]["standards"])
        self.assertEqual(verify.verify(*args, release=True), build)
        with patch.dict(av, status="not_run", reason="omitted"):
            with self.assertRaisesRegex(ValueError, "Missing required scan"):
                verify.verify(*args)  # A claimed release requires all checks, even without the CLI flag.
            with patch.dict(build, profile="local", tag=None, runId=None):
                self.assertEqual(verify.verify(*args), build)
                with self.assertRaisesRegex(ValueError, "release evidence"):
                    verify.verify(*args, release=True)
        with self.assertRaisesRegex(ValueError, "Wrong full package"):
            verify.verify(b"", args[2], args[1])
        for target, change in [
            (build, {"lockfiles": {}}), (build, {"rebuild": "not_run"}), (build, {"profile": "local"}),
            (build, {"runId": "invalid"}), (build, {"dirty": 0}),
            (tests, {"skipped": 1}), (tests, {"checks": ["lint"]}), (tests, {"vitest": True}),
            (tests, {"checks": [check for check in verify.CHECKS if not check.startswith("bench:cold")]}),
            (tests, {"keygenFixtures": 0}), (tests["full"]["browser"][0], {"passed": 0}),
            (interop, {"openssl": "wrong"}),
            (interop["standards"], {"parameters": []}), (interop["full"], {"sha256": args[2]["sha256"]}),
            (docs["standards/cbom.cdx.json"]["components"][0], {"name": "SHRINCS"}),
            (docs["full/cbom.cdx.json"]["components"][-1], {"name": "SHRINCS"}),
            (docs["full/cbom.cdx.json"]["components"][0]["cryptoProperties"]["algorithmProperties"],
             {"certificationLevel": ["FIPS140-3-L3"]}),
            (docs["full/sbom.cdx.json"]["components"][0], {"version": "0.0.0"}),
            (docs["standards/sbom.cdx.json"]["metadata"]["component"], {"version": "0.0.0"}),
            (docs["standards/sbom.spdx.json"]["packages"][1], {"name": "wrong"}),
            (docs["full/dependency-inventory.json"]["components"][0], {"sha512": "a"*128}),
            (docs["full/dependency-inventory.json"], {"runtimeNpmDependencies": ["other"]}),
            (av, {"status": "not_run"}), (av["scannedFiles"], {"full": 1}), (vulns["osv"], {"findings": 1}),
            (av, {"scanner": ""}), (av, {"detections": False}), (av, {"checkedAt": "not a timestamp"}),
            (vulns["osv"], {"queries": 1}), (vulns["rustsec"]["lockfile"], {"dependency-count": 1}),
            (vulns["npm"]["vulnerabilities"], {"critical": 1}),
        ]:
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(ValueError):
                verify.verify(*args, release=True)


class PackagePolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as dest:
            name = subprocess.check_output(["npm", "pack", "--offline", "--ignore-scripts", "--silent",
                                            "--cache", dest, "--pack-destination", dest], text=True).strip()
            cls.package = (Path(dest) / name).read_bytes()
        cls.info, cls.files = verify.archive_info(cls.package, VERSION, "full")

    def test_built_npm_archive(self):
        self.assertEqual(self.info["files"], len(self.files))
        self.assertEqual(self.info["sha256"], hashlib.sha256(self.package).hexdigest())
        self.assertEqual(self.info["wasmSha256"], hashlib.sha256(self.files["dist/pkg/fips_crypto_wasm_bg.wasm"]).hexdigest())
        with self.assertRaisesRegex(ValueError, "profile"):
            verify.archive_info(self.package, VERSION, "standards")

    def mutate(self, manifest=None, extra=None, omit=None):
        # Keep the real pack layout. The file policy examines names and manifest
        # fields, so avoid recompressing other payloads on every negative test.
        pkg = json.loads(self.files["package.json"])
        pkg.update(manifest or {})
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            for name in self.files:
                if name == omit:
                    continue
                item = tarfile.TarInfo("package/" + name)
                data = json.dumps(pkg).encode() if name == "package.json" else b"x"
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            if extra is not None:
                archive.addfile(extra)
        return buf.getvalue()

    def test_identity_hooks_and_dependencies(self):
        changes = [{"name": "other"}, {"version": "0.0.0"}, {"bin": {}}, {"exports": {}}]
        changes += [{"scripts": {hook: "never executed"}} for hook in
                    ("install", "preinstall", "postinstall", "prepare", "dependencies", "prepack",
                     "postpack", "predependencies", "postdependencies", "publish", "postpublish")]
        changes += [{key: {"other": "1"}} for key in
                    ("dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "workspaces")]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify.archive_info(self.mutate(change), VERSION, "full")

    def test_package_routing_and_profile(self):
        pkg = json.loads(self.files["package.json"])
        root = pkg["exports"]["."]
        # Changing conditional export order changes Node's entry point.
        for target in [{**root, "import": "./dist/esm/legacy.js"}, dict(reversed(root.items()))]:
            changed = {**pkg["exports"], ".": target}
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "Changed export targets"):
                verify.archive_info(self.mutate({"exports": changed}), VERSION, "full")
        for change in ({"private": True}, {"browser": "x"}, {"main": "./examples/providers.mjs"},
                       {"publishConfig": {"registry": "invalid"}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify.archive_info(self.mutate(change), VERSION, "full")
        with self.assertRaisesRegex(ValueError, "Unknown package profile"):
            verify.archive_info(self.package, VERSION, "unknown")

    def test_incomplete_or_concatenated_tar_streams(self):
        import gzip
        raw = gzip.decompress(self.mutate())
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            archive.getmembers()
            end = archive.offset
        for data in (raw[:end], raw + raw):
            with self.subTest(length=len(data)), self.assertRaisesRegex(ValueError, "tar ending"):
                verify.archive_info(gzip.compress(data), VERSION, "full")
        for omitted in ("dist/cjs/providers.js", "dist/node-esm/testing.js", "dist/types/testing.d.ts"):
            with self.subTest(file=omitted), self.assertRaisesRegex(ValueError, "Unexpected package contents"):
                verify.archive_info(self.mutate(omit=omitted), VERSION, "full")

    def test_unexpected_tar_entries_and_expansion(self):
        symlink = tarfile.TarInfo("package/docs/EXTRA.md")
        symlink.type = tarfile.SYMTYPE
        symlink.linkname = "../README.md"
        for entry in [symlink, *map(tarfile.TarInfo, ("package/../outside", "package/package.json",
                                                     "package/binding.gyp", "package/dist/extra.js", "outside"))]:
            with self.subTest(entry=entry.name), self.assertRaises(ValueError):
                verify.archive_info(self.mutate(extra=entry), VERSION, "full")
        with patch.object(verify, "LIMIT", len(self.package)), self.assertRaisesRegex(ValueError, "Oversized"):
            verify.archive_info(self.package, VERSION, "full")


class Collection(unittest.TestCase):
    def test_no_skipped_vitest_cases(self):
        report = dict(success=True, numPassedTests=5, numTotalTests=5, numFailedTests=0,
                      numPendingTests=0, numTodoTests=0)
        self.assertEqual(evidence.vitest_passed(report), 5)
        for change in ({"success": False}, {"numPassedTests": 0}, {"numTotalTests": 6}, {"numFailedTests": 1},
                       {"numPendingTests": 1}, {"numTodoTests": 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.vitest_passed(dict(report, **change))

    def test_no_ignored_or_filtered_rust_cases(self):
        passed = "test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.0s"
        self.assertEqual(evidence.rust_passed(passed + "\n" + passed), 16)
        for output in ("", passed.replace("8 passed", "0 passed"), passed.replace("0 ignored", "1 ignored"),
                       passed.replace("0 filtered", "1 filtered"), passed + "\ntest result: FAILED."):
            with self.subTest(output=output), self.assertRaises(ValueError):
                evidence.rust_passed(output)

    def test_complete_browser_matrix_only(self):
        rows = [f"{engine} 1.0 {bundler} {scenario} 2 checks passed"
                for engine, bundler, scenario in itertools.product(
                    ("chromium", "firefox", "webkit"), ("webpack", "vite", "esbuild"),
                    ("metadata", "crypto", "bad-wasm", "rng-failure", "worker"))]
        self.assertEqual(len(evidence.browser_results("\n".join(rows))), 45)
        for last in ("", rows[0], rows[-1].replace("2 checks", "0 checks"), rows[-1].replace("webkit", "other")):
            with self.subTest(last=last), self.assertRaises((ValueError, KeyError)):
                evidence.browser_results("\n".join(rows[:-1] + [last]))

    @patch.object(evidence, "run")
    def test_release_identity(self, run):
        repo = "fzheng/fips-crypto"
        ref = "refs/tags/v" + VERSION
        identity = dict(GITHUB_REPOSITORY=repo, GITHUB_REF=ref, GITHUB_SHA="a" * 40, GITHUB_RUN_ID="123",
                        GITHUB_WORKFLOW_REF=f"{repo}/.github/workflows/publish.yml@{ref}")
        run.side_effect = lambda *cmd: "a" * 40 if cmd[1] == "rev-parse" else ""
        with patch.dict(os.environ, identity, clear=True):
            release = evidence.source(True, True)
            self.assertEqual(release["profile"], "release")
            self.assertEqual(release["tag"], "v" + VERSION)
            self.assertEqual(release["commit"], identity["GITHUB_SHA"])
            for key in identity:
                with self.subTest(key=key), patch.dict(os.environ, {key: "wrong"}), self.assertRaises(ValueError):
                    evidence.source(True, True)
            run.side_effect = lambda *cmd: "changed" if cmd[1] == "status" else "a" * 40
            with self.assertRaisesRegex(ValueError, "clean"):
                evidence.source(True, True)
            self.assertTrue(evidence.source(False, False)["dirty"])

    @patch.object(evidence, "run")
    def test_rebuild_compares_package_bytes(self, _run):
        def pack(_root, dest):
            (dest / "package.tgz").write_bytes(b"rebuilt")

        with patch.object(evidence, "pack", pack), redirect_stdout(io.StringIO()):
            evidence.compare_build({"package.tgz": b"rebuilt"})
            with self.assertRaisesRegex(ValueError, "differs"):
                evidence.compare_build({"package.tgz": b"different"})


class ScannerReports(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch("urllib.request.urlopen", side_effect=AssertionError("No network in unit tests")))
        self.run = self.enterContext(patch.object(scans, "run"))

    def test_osv_batches_and_incomplete_results(self):
        queries = scans.osv_queries()
        self.assertEqual({q["package"]["ecosystem"] for q in queries}, {"npm", "crates.io"})
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"results":[{}]}')):
            self.assertEqual(scans.query_osv(queries[:1]), [{}])
        for reply in (b'{"results":[{}],"error":"incomplete"}', b'{"results":[],"results":[{}]}'):
            with patch("urllib.request.urlopen", return_value=io.BytesIO(reply)), self.assertRaises(ValueError):
                scans.query_osv(queries[:1])
        batches = []

        def clean(batch):
            batches.append(len(batch))
            return [{} for _ in batch]

        self.assertEqual(scans.check_osv(queries[:1] * 251, clean)["queries"], 251)
        self.assertEqual(batches, [250, 1])
        self.assertEqual(scans.check_osv(queries[:1], lambda _: [{"vulns": []}])["findings"], 0)
        with self.assertRaises(ValueError):
            scans.check_osv([], clean)
        for result in (None, {}, [], [{}, {}], [None], [{"next_page_token": "abc"}],
                       [{"error": "failed"}], [{"vulns": [{"id": "finding"}]}]):
            with self.subTest(result=result), self.assertRaises(ValueError):
                scans.check_osv(queries[:1], lambda _: result)

    @patch.object(scans, "check_osv", return_value={"queries": 1, "findings": 0})
    def test_advisory_reports(self, _osv):
        npm = {"metadata": {"dependencies": {"dev": 100}, "vulnerabilities": NPM_COUNTS.copy()}, "vulnerabilities": {}}
        rust = {"settings": {"ignore": []}, "database": {"advisory-count": 100}, "warnings": {},
                "lockfile": {"dependency-count": 25}, "vulnerabilities": {"count": 0, "found": False, "list": []}}
        self.run.side_effect = [json.dumps(npm), json.dumps(rust), "npm-version", "cargo-audit-version"]
        report = scans.advisories()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["rustsec"]["findings"], 0)
        for js, rs in [(dict(npm, error="failed"), rust), (dict(npm, vulnerabilities={"unexpected": {}}), rust),
                       (dict(npm, metadata=dict(npm["metadata"], vulnerabilities={"total": 0})), rust),
                       (npm, dict(rust, vulnerabilities={"count": 0, "found": False, "list": ["finding"]})),
                       (npm, dict(rust, vulnerabilities={"count": 1, "found": True})),
                       (npm, dict(rust, settings={"ignore": ["advisory"]})),
                       (npm, dict(rust, database={"advisory-count": 0}))]:
            self.run.side_effect = [json.dumps(js), json.dumps(rs)]
            with self.assertRaises(ValueError):
                scans.advisories()
        self.run.side_effect = ["broken JSON"]
        with self.assertRaises(json.JSONDecodeError):
            scans.advisories()

    def test_clamav_requires_fresh_signatures_and_complete_clean_scans(self):
        archives = {"full": ("full.tgz", {"a": b"a", "b": b"b"}), "standards": ("standards.tgz", {"c": b"c"})}

        def version(hours=0):
            stamp = datetime.now() + timedelta(hours=hours)
            return "ClamAV 1.4.0/12345/" + stamp.strftime("%a %b %d %H:%M:%S %Y")

        clean = "Scanned files: 3\nInfected files: 0"
        self.run.side_effect = [version(), clean, clean.replace("3", "2")]
        result = scans.malware(archives)
        self.assertEqual(result["scannedFiles"], {"full": 3, "standards": 2})
        self.assertEqual(result["detections"], 0)
        for value in ("ClamAV 1.4.0", version(-80), version(2)):
            self.run.side_effect = [value]
            with self.subTest(value=value), self.assertRaises(ValueError):
                scans.malware(archives)
        for summary in ("", "Scanned files: 3", clean.replace("3", "2"), clean.replace("0", "1"),
                        clean + "\nTotal errors: 1", clean + "\nInfected files: 1", clean + "\nScanned files: 0"):
            self.run.side_effect = [version(), summary]
            with self.subTest(summary=summary), self.assertRaises(ValueError):
                scans.malware(archives)
        self.run.side_effect = [version(), subprocess.CalledProcessError(2, "clamscan")]
        with self.assertRaises(subprocess.CalledProcessError):
            scans.malware(archives)
