"""Run the workflow's isolated artifact gate with local fixtures and no credentials."""
import json
import os
import re
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from verify import checksums, names, sha

VERSION = json.loads(Path("package.json").read_bytes())["version"]


class PublishGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = Path(".github/workflows/publish.yml").read_text()
        # Exercise the actual inline check. Privileged jobs cannot trust a
        # validator shipped inside the same artifact they are verifying.
        body = cls.workflow.split("python3 -I - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        cls.script = textwrap.dedent(body)

    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.files = {name: name.encode() for name in names(VERSION)}
        for name, data in self.files.items():
            (self.folder / name).write_bytes(data)
        self.manifest = self.folder / "SHA256SUMS"
        self.manifest.write_bytes(checksums(self.files))

    def accepts(self, tag="v" + VERSION, digest=None):
        env = {"GITHUB_REF_NAME": tag, "EXPECTED": digest or sha(self.manifest.read_bytes())}
        result = subprocess.run([sys.executable, "-I", "-"], input=self.script, cwd=self.folder,
                                text=True, env=env, capture_output=True)
        return result.returncode == 0

    def test_only_expected_archives_and_release_identity(self):
        self.assertTrue(self.accepts())
        self.assertFalse(self.accepts("v" + VERSION + "-other"))
        self.assertFalse(self.accepts("v" + VERSION + "/other"))
        self.assertFalse(self.accepts(digest="0" * 64))
        (self.folder / ".npmrc").write_text("# unexpected configuration")
        self.assertFalse(self.accepts())

    def test_rejects_swapped_archives_and_missing_evidence(self):
        for name, data in self.files.items():
            path = self.folder / name
            path.write_bytes(b"changed")
            self.assertFalse(self.accepts())
            path.unlink()
            self.assertFalse(self.accepts())
            path.write_bytes(data)

    def test_rejects_partial_duplicate_or_noncanonical_manifests_even_with_matching_digest(self):
        original = self.manifest.read_bytes()
        line = original.splitlines(keepends=True)[0]
        for data in (line, original + line, original.replace(b"  fips-", b"  ../fips-")):
            self.manifest.write_bytes(data)
            self.assertFalse(self.accepts())

    def test_rejects_symlinks_even_if_the_target_has_matching_bytes(self):
        name = next(iter(self.files))
        path = self.folder / name
        with TemporaryDirectory() as temp:
            target = Path(temp) / "outside"
            target.write_bytes(path.read_bytes())
            path.unlink()
            os.symlink(target, path)
            self.assertFalse(self.accepts())

    def test_privileged_jobs_check_downloads_before_using_them(self):
        for name, action, gate in (("attest", "uses: actions/attest@", "&verify-release"),
                                   ("publish", "npm publish ", "*verify-release"),
                                   ("release", "gh release create ", "*verify-release")):
            job = re.split(r"\n  [a-z_][a-z0-9_-]*:\n", self.workflow.split("\n  " + name + ":\n")[1])[0]
            self.assertNotIn("actions/checkout@", job)
            self.assertLess(job.index("uses: actions/download-artifact@"), job.index(gate))
            self.assertLess(job.index(gate), job.index(action))

    def test_post_release_verification_is_read_only_and_uses_the_tested_archive(self):
        job = self.workflow.split("\n  verify_npm:\n")[1]
        self.assertIn("needs: [build, release]", job)
        self.assertIn("permissions:\n      contents: read", job)
        for disallowed in (": write", "id-token:", "secrets.", "npm publish "):
            self.assertNotIn(disallowed, job)
        self.assertLess(job.index("uses: actions/download-artifact@"), job.index("*verify-release"))
        self.assertLess(job.index("*verify-release"), job.index("uses: actions/checkout@"))
        self.assertIn("ref: ${{ github.sha }}", job)
        self.assertIn("persist-credentials: false", job)
        self.assertIn("working-directory: source", job)
        self.assertIn('scripts/security/verify_npm.py "$GITHUB_REF_NAME" "$GITHUB_SHA" ..', job)
        self.assertNotIn("--allow-older", job)
        self.assertNotIn("workflow_dispatch:", self.workflow)


class ManualVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = Path(".github/workflows/verify-npm.yml").read_text()
        _, fetch, cls.check = cls.workflow.split("        run: |\n")
        cls.fetch = textwrap.dedent(fetch.split("\n      - name:", 1)[0])

    def test_dispatch_has_no_publish_permissions_or_credentialed_npm_step(self):
        self.assertIn("on:\n  workflow_dispatch:", self.workflow)
        self.assertIn("permissions:\n  contents: read\n  attestations: read", self.workflow)
        self.assertIn("persist-credentials: false", self.workflow)
        for disallowed in ("push:", ": write", "id-token:", "secrets.", "npm publish", "release create"):
            self.assertNotIn(disallowed, self.workflow)
        self.assertNotIn("GH_TOKEN", self.workflow.split("      - name: Verify npm", 1)[1])
        self.assertIn('cd "$RUNNER_TEMP/release"', self.check)
        self.assertIn('"$GITHUB_WORKSPACE/scripts/security/verify_npm.py" "$TAG" "$COMMIT" . --allow-older', self.check)

    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.env = dict(os.environ, RUNNER_TEMP=str(self.folder), GITHUB_OUTPUT=str(self.folder / "output"),
                        GITHUB_REPOSITORY="fzheng/fips-crypto")
        self.env.pop("GH_TOKEN", None)

    def run_fetch(self, tag, reject=False):
        # Substitute only the GitHub calls. Exercise the actual tag parsing,
        # Git object resolution, data extraction and output handling.
        fake = 'gh() { echo "$*" >> calls; }\n'
        if reject:
            fake = 'gh() { echo "$*" >> calls; [[ "$1" != attestation ]]; }\n'
        return subprocess.run(["bash", "-eo", "pipefail", "-c", fake + self.fetch], cwd=self.folder,
                              env=dict(self.env, INPUT_TAG=tag), capture_output=True, text=True)

    def test_invalid_or_missing_tags_never_reach_github(self):
        subprocess.run(["git", "init", "-q"], cwd=self.folder, check=True)
        for tag in ("main", "", "../v2.2.0", "v2.2.0\ncommit=bad", "v2.2.0; touch bad", "v2.2.0"):
            with self.subTest(tag=tag):
                self.assertNotEqual(self.run_fetch(tag).returncode, 0)
        for name in ("calls", "bad", "output"):
            self.assertFalse((self.folder / name).exists())

    def test_annotated_tag_supplies_data_and_peeled_commit_and_requires_attestation(self):
        def git(*args):
            return subprocess.check_output(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                                            "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                                           cwd=self.folder, text=True).strip()

        git("init", "-q")
        (self.folder / "README.md").write_text("release")
        (self.folder / "package.json").write_text("{}")
        git("add", "README.md", "package.json")
        git("commit", "-qm", "release")
        commit = git("rev-parse", "HEAD")
        git("tag", "-a", "v2.2.0", "-m", "release")
        (self.folder / "README.md").write_text("later")
        git("commit", "-qam", "later")
        result = self.run_fetch("2.2.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.folder / "release/README.md").read_text(), "release")
        self.assertEqual((self.folder / "output").read_text(), f"tag=v2.2.0\ncommit={commit}\n")
        download, verify = (self.folder / "calls").read_text().splitlines()
        self.assertIn("release download v2.2.0", download)
        self.assertIn("--pattern fips-crypto-2.2.0.tgz", download)
        self.assertIn("attestation verify", verify)
        self.assertIn("--signer-workflow fzheng/fips-crypto/.github/workflows/publish.yml", verify)
        self.assertIn(f"--source-ref refs/tags/v2.2.0 --source-digest {commit}", verify)
        (self.folder / "release").rename(self.folder / "first")
        (self.folder / "output").unlink()
        self.assertNotEqual(self.run_fetch("v2.2.0", reject=True).returncode, 0)
        self.assertFalse((self.folder / "output").exists())
