"""Exercise the shared Actions lookup offline, substituting only the GitHub API."""
import json
import os
import runpy
import subprocess
import textwrap
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

WORKFLOWS = Path(".github/workflows")
SHA = "a" * 40
REPO = "fzheng/fips-crypto"


class DevSync(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        workflow = (WORKFLOWS / "dev-sync.yml").read_text()
        self.script = self.root / "lookup.py"
        self.script.write_text(textwrap.dedent(workflow.split("        run: |\n", 1)[1]))
        self.push = dict(ref="refs/heads/dev", after=SHA, forced=False, created=False, deleted=False)
        self.run = dict(path=".github/workflows/ci.yml", event="push", head_branch="main", head_sha=SHA,
                        status="completed", conclusion="success", html_url="https://github.com/example/run")

    def lookup(self, workflow="ci.yml", *, main=SHA, runs=None):
        event, output, summary = (self.root / name for name in ("event", "output", "summary"))
        event.write_text(json.dumps(self.push))
        output.write_text("")
        summary.write_text("")
        env = dict(GITHUB_REPOSITORY=REPO, GITHUB_SHA=SHA, GITHUB_EVENT_PATH=str(event),
                   CALLER_REF=f"{REPO}/.github/workflows/{workflow}@refs/heads/dev",
                   GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary))
        if runs is None:
            runs = json.dumps(dict(total_count=1, workflow_runs=[self.run]))
        responses = [json.dumps({"object": {"sha": main}}), runs]
        with patch.dict(os.environ, env, clear=True), redirect_stdout(StringIO()), \
                patch("subprocess.check_output", side_effect=responses) as api:
            runpy.run_path(str(self.script))
        self.calls = [call.args[0] for call in api.call_args_list]
        self.summary = summary.read_text()
        self.assertIn(output.read_text(), ("reuse=true\n", "reuse=false\n"))
        return output.read_text() == "reuse=true\n"

    def test_each_workflow_uses_its_own_successful_main_push(self):
        for workflow in ("ci.yml", "security.yml"):
            self.run["path"] = f".github/workflows/{workflow}"
            self.assertTrue(self.lookup(workflow))
            self.assertIn(self.run["html_url"], self.summary)
            self.assertEqual(self.calls, [
                ["gh", "api", f"repos/{REPO}/git/ref/heads/main"],
                ["gh", "api", f"repos/{REPO}/actions/workflows/{workflow}/runs"
                              f"?branch=main&event=push&head_sha={SHA}&per_page=1"],
            ])

    def test_new_dev_commit_runs_all_checks_without_searching_history(self):
        self.assertFalse(self.lookup(main="b" * 40))
        self.assertEqual(len(self.calls), 1)

    def test_only_normal_dev_updates_can_reuse_results(self):
        for change in (dict(ref="refs/heads/main"), dict(after="b" * 40), dict(forced=True),
                       dict(created=True), dict(deleted=True), dict(forced=None)):
            with self.subTest(change=change), patch.dict(self.push, change):
                self.assertFalse(self.lookup())
                self.assertEqual(self.calls, [])

    def test_other_runs_and_unfinished_or_unsuccessful_checks_do_not_count(self):
        for change in (dict(path=".github/workflows/security.yml"), dict(head_branch="dev"),
                       dict(head_sha="b" * 40), dict(event="pull_request"), dict(event="schedule"),
                       dict(status="in_progress"), dict(status="queued"), dict(conclusion="failure"),
                       dict(conclusion="cancelled"), dict(conclusion="skipped"), dict(conclusion=None)):
            with self.subTest(change=change), patch.dict(self.run, change):
                self.assertFalse(self.lookup())

    def test_ambiguous_missing_and_unavailable_results_run_checks(self):
        for response in (json.dumps(dict(total_count=2, workflow_runs=[self.run])),
                         json.dumps(dict(total_count=0, workflow_runs=[])), "{}", "invalid",
                         subprocess.TimeoutExpired("gh", 15), subprocess.CalledProcessError(1, "gh")):
            with self.subTest(response=response):
                self.assertFalse(self.lookup(runs=response))

    def test_only_dev_pushes_can_gate_the_test_and_codeql_matrices(self):
        for workflow, matrices in (("ci.yml", ("rust-tests", "js-tests")), ("security.yml", ("analysis",))):
            source = (WORKFLOWS / workflow).read_text()
            self.assertIn("  pull_request:\n", source)
            self.assertIn("  sync:\n    if: github.event_name == 'push' && github.ref == 'refs/heads/dev' "
                          "&& github.run_attempt == '1'", source)
            self.assertIn("uses: ./.github/workflows/dev-sync.yml", source)
            self.assertEqual(source.count("needs: sync"), len(matrices))
            for matrix in matrices:
                job = source.split(f"\n  {matrix}:\n")[1].split("    strategy:")[0]
                self.assertIn("needs: sync", job)
                self.assertIn("!cancelled() && (needs.sync.result != 'success' || "
                              "needs.sync.outputs.reuse != 'true')", job)

    def test_run_titles_identify_the_workflow_and_trigger(self):
        for filename, fields in {
            "ci.yml": ("CI", "github.event.number", "github.base_ref", "github.ref_name", "github.sha"),
            "security.yml": ("Security checks", "github.event.number", "github.base_ref", "github.ref_name",
                             "github.sha", "Scheduled", "Manual"),
            "publish.yml": ("Publish", "github.ref_name"),
            "verify-npm.yml": ("Verify npm package and README", "inputs.tag", "github.ref_name"),
        }.items():
            source = (WORKFLOWS / filename).read_text()
            title = source.split("run-name: ", 1)[1].split("\non:", 1)[0]
            for field in fields:
                self.assertIn(field, title)
        publish = (WORKFLOWS / "publish.yml").read_text()
        self.assertIn("on:\n  push:\n    tags: ['v*']\n\npermissions:", publish)
