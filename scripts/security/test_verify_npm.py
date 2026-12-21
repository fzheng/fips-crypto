"""Offline release verification with simulated registry, npm CLI and clock."""
import base64
import hashlib
import io
import json
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import verify_npm as public

VERSION = "1.2.3"
COMMIT = "a" * 40
ARCHIVE = b"tested archive"
INFO = {"name": public.names(VERSION)[0], "integrity": "sha512-tested"}
FILES = {"README.md": b"# Quick start\n", "index.js": b"example"}
URL = public.REGISTRY + "fips-crypto/-/" + INFO["name"]


def registry(version=VERSION):
    dist = {"integrity": INFO["integrity"], "tarball": public.REGISTRY + "fips-crypto/-/" + public.names(version)[0],
            "signatures": [{}], "attestations": {"url": public.REGISTRY + "-/npm/v1/attestations/fips-crypto@" + version}}
    package = {"name": "fips-crypto", "version": version, "dist": dist}
    return {"name": "fips-crypto", "versions": {version: package}, "dist-tags": {"latest": VERSION},
            "readme": FILES["README.md"].decode()}


def audit(commit=COMMIT, archive=ARCHIVE, path=".github/workflows/publish.yml", ref="refs/tags/v" + VERSION):
    workflow = {"repository": public.REPOSITORY, "ref": ref, "path": path}
    source = {"uri": f"git+{public.REPOSITORY}@{ref}", "digest": {"gitCommit": commit}}
    build = {"externalParameters": {"workflow": workflow}, "resolvedDependencies": [source]}
    subject = {"name": "pkg:npm/fips-crypto@" + VERSION, "digest": {"sha512": hashlib.sha512(archive).hexdigest()}}
    statement = {"predicateType": public.PROVENANCE, "subject": [subject], "predicate": {"buildDefinition": build}}
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    bundle = {"predicateType": public.PROVENANCE, "bundle": {"dsseEnvelope": {"payload": payload}}}
    entry = {"name": "fips-crypto", "version": VERSION, "registry": public.REGISTRY, "attestationBundles": [bundle]}
    return {"invalid": [], "missing": [], "verified": [entry]}


class PublishedPackage(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(io.StringIO()))
        self.metadata = self.enterContext(patch.object(public, "metadata", return_value=registry()))
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.npm))
        self.sleep = self.enterContext(patch.object(public.time, "sleep"))
        self.tarball = ARCHIVE
        self.files = FILES.copy()
        self.packages = {"": {}, "node_modules/fips-crypto": {
            "version": VERSION, "integrity": INFO["integrity"], "resolved": URL}}
        self.report = audit()

    def npm(self, command, cwd, **kwargs):
        self.assertIn("--registry=https://registry.npmjs.org/", command)
        self.assertIn("--ignore-scripts", command)
        self.assertIn("--cache=" + str(cwd / "cache"), command)
        if command[1] == "pack":
            self.assertEqual(command[2], "fips-crypto@" + VERSION)
            (cwd / INFO["name"]).write_bytes(self.tarball)
        elif command[1] == "install":
            self.assertIn("fips-crypto@" + VERSION, command)
            (cwd / "package-lock.json").write_text(json.dumps({"packages": self.packages}))
            root = cwd / "node_modules/fips-crypto"
            root.mkdir(parents=True)
            for name, data in self.files.items():
                (root / name).write_bytes(data)
        else:
            self.assertEqual(command[1:4], ["audit", "signatures", "--include-attestations"])
        return subprocess.CompletedProcess(command, 0, json.dumps(self.report).encode(), b"")

    def check(self):
        public.check_public_copy(VERSION, COMMIT, ARCHIVE, INFO, FILES)

    def test_wait_for_version_latest_readme_and_provenance_then_verify_clean_install(self):
        doc = registry()
        unsigned = registry()
        del unsigned["versions"][VERSION]["dist"]["attestations"]
        self.metadata.side_effect = [dict(doc, versions={}), {**doc, "dist-tags": {"latest": "1.2.2"}},
                                     dict(doc, readme="previous release"), unsigned, doc]
        public.wait_for_npm(self.check)
        self.assertEqual(self.sleep.call_count, 4)
        self.sleep.assert_called_with(30)
        self.assertEqual([call.args[0][1] for call in self.run.call_args_list], ["pack", "install", "audit"])

    def test_tarball_404_retries_in_a_new_directory(self):
        def delayed(command, **kwargs):
            if self.run.call_count == 1:
                return subprocess.CompletedProcess(command, 1, b"", b"npm error code E404\n")
            return self.npm(command, **kwargs)

        self.run.side_effect = delayed
        public.wait_for_npm(self.check)
        self.sleep.assert_called_once_with(30)
        first, second = self.run.call_args_list[:2]
        self.assertNotEqual(first.kwargs["cwd"], second.kwargs["cwd"])
        self.assertFalse(first.kwargs["cwd"].exists())

    def test_stale_readme_times_out_with_reason(self):
        self.metadata.return_value.pop("readme")
        with patch.object(public.time, "monotonic", side_effect=[0, 0, 30, 60]):
            with self.assertRaisesRegex(TimeoutError, "3 attempts.*README"):
                public.wait_for_npm(self.check, timeout=60)
        self.assertEqual(self.sleep.call_count, 2)
        self.run.assert_not_called()

    def test_wrong_registry_identity_or_digest_never_installs_or_retries(self):
        for change in ({"tarball": "https://example.org/file.tgz"}, {"integrity": "sha512-other"},
                       {"attestations": {"url": "https://example.org"}}):
            doc = registry()
            doc["versions"][VERSION]["dist"].update(change)
            self.metadata.return_value = doc
            with self.subTest(change=change), self.assertRaises(ValueError):
                public.wait_for_npm(self.check)
        self.run.assert_not_called()
        self.sleep.assert_not_called()

    def test_archive_mismatch_stops_before_install(self):
        self.tarball = b"another tarball"
        with self.assertRaisesRegex(ValueError, "tarball"):
            public.wait_for_npm(self.check)
        self.assertEqual(self.run.call_count, 1)
        self.sleep.assert_not_called()

    def test_reject_changed_readme_extra_files_dependencies_and_lockfile(self):
        self.files["README.md"] = b"stale"
        with self.assertRaisesRegex(ValueError, "README"):
            self.check()
        self.files = dict(FILES, extra=b"extra")
        with self.assertRaisesRegex(ValueError, "file set"):
            self.check()
        self.files = FILES.copy()
        self.packages["node_modules/other"] = {}
        with self.assertRaisesRegex(ValueError, "dependencies"):
            self.check()
        del self.packages["node_modules/other"]
        self.packages["node_modules/fips-crypto"]["resolved"] = "file:local"
        with self.assertRaisesRegex(ValueError, "lockfile"):
            self.check()

    def test_provenance_must_match_the_workflow_tag_commit_and_package(self):
        for report in (audit(commit="b" * 40), audit(ref="refs/heads/main"), audit(path="other.yml"),
                       audit(archive=b"other"), dict(audit(), invalid=[{}])):
            with self.subTest(), self.assertRaises(ValueError):
                public.check_provenance(report, VERSION, COMMIT, ARCHIVE)
        self.report["verified"][0]["attestationBundles"] = []
        with self.assertRaises(public.Pending):
            self.check()

    def test_only_non_latest_prereleases_skip_registry_readme(self):
        version = VERSION + "-rc.1"
        doc = registry(version)
        doc.pop("readme")
        public.check_metadata(doc, version, INFO["integrity"], "prerelease")
        doc["dist-tags"]["latest"] = version
        with self.assertRaisesRegex(public.Pending, "README"):
            public.check_metadata(doc, version, INFO["integrity"], "prerelease")

    def test_manual_check_of_superseded_version_still_checks_the_installed_readme(self):
        doc = self.metadata.return_value
        doc["dist-tags"]["latest"] = "1.10.0"
        doc["versions"].update(registry("1.10.0")["versions"])
        doc["readme"] = "new version"
        with self.assertRaisesRegex(public.Pending, "latest"):
            self.check()
        public.check_public_copy(VERSION, COMMIT, ARCHIVE, INFO, FILES, allow_older=True)
        self.files["README.md"] = b"new version"
        with self.assertRaisesRegex(ValueError, "README"):
            public.check_public_copy(VERSION, COMMIT, ARCHIVE, INFO, FILES, allow_older=True)

    def test_manual_check_waits_for_propagation(self):
        doc = self.metadata.return_value
        doc.pop("readme")
        doc["versions"].update(registry("1.2.2")["versions"])
        for latest in ("1.2.2", "3.0.0", None, VERSION):
            doc["dist-tags"]["latest"] = latest
            with self.subTest(latest=latest), self.assertRaises(public.Pending):
                public.check_public_copy(VERSION, COMMIT, ARCHIVE, INFO, FILES, allow_older=True)
        self.run.assert_not_called()

    def test_tag_and_readme_must_match_before_contacting_npm(self):
        version = json.loads(Path("package.json").read_bytes())["version"]
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / public.names(version)[0]).write_bytes(ARCHIVE)
            with self.assertRaisesRegex(ValueError, "Tag"):
                public.verify("wrong", COMMIT, directory)
            with patch.object(public, "archive_info", return_value=(INFO, FILES)):
                with self.assertRaisesRegex(ValueError, "README"):
                    public.verify("v" + version, COMMIT, directory)
        self.metadata.assert_not_called()


class RegistryFailures(unittest.TestCase):
    def test_http_retries_and_response_policy(self):
        with patch.object(public.http.client, "HTTPSConnection") as connection:
            response = connection.return_value.getresponse.return_value
            for code in (404, 408, 429, 503):
                response.status = code
                with self.subTest(code=code), self.assertRaises(public.Pending):
                    public.metadata()
            response.status = 403
            with self.assertRaises(ValueError):
                public.metadata()
            response.status = 200
            response.read.return_value = json.dumps(registry()).encode()
            self.assertEqual(public.metadata(), registry())
            connection.return_value.request.assert_called_with(
                "GET", "/fips-crypto", headers={"Accept": "application/json", "Cache-Control": "no-cache"})

    def test_npm_retries_only_transient_failures(self):
        with patch.object(subprocess, "run") as run:
            for code in ("ETARGET", "ETIMEDOUT", "EAI_AGAIN", "E429", "E503", "EINTEGRITY", "E403"):
                run.return_value = subprocess.CompletedProcess([], 1, b"", f"npm error code {code}\n".encode())
                error = ValueError if code in ("EINTEGRITY", "E403") else public.Pending
                with self.subTest(code=code), self.assertRaisesRegex(error, code):
                    public.npm(Path("."), "pack")
            for invalid, error in (([], public.Pending), ([{}], ValueError)):
                report = json.dumps({"invalid": invalid, "missing": [{}]}).encode()
                run.return_value = subprocess.CompletedProcess([], 1, report, b"")
                with self.assertRaises(error):
                    public.npm(Path("."), "audit", "signatures")
