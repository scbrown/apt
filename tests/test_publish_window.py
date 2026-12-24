#!/usr/bin/env python3
"""The Saturday pause, and that the publish workflow really obeys it."""
import datetime
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import publish_window  # noqa: E402

WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/publish.yml").read_text())
UTC = datetime.timezone.utc


class Window(unittest.TestCase):
    def test_edges(self):
        for text, expected in {
            "2026-12-26T08:44:59": True, "2026-12-26T08:45:00": False, "2026-12-26T09:00:00": False,
            "2026-12-26T12:59:59": False, "2026-12-26T13:00:00": True,
            "2026-12-25T10:00:00": True, "2026-12-27T10:00:00": True,
        }.items():
            now = datetime.datetime.fromisoformat(text).replace(tzinfo=UTC)
            self.assertIs(publish_window.is_open(now), expected, text)

    def test_other_zones_are_converted_and_no_zone_is_refused(self):
        west = datetime.timezone(datetime.timedelta(hours=-5))
        self.assertFalse(publish_window.is_open(datetime.datetime(2026, 12, 26, 5, 0, tzinfo=west)))
        with self.assertRaises(ValueError):
            publish_window.is_open(datetime.datetime(2026, 12, 26, 10, 0))


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / "bin").mkdir()

    def step(self, job, name):
        return next(s for s in WORKFLOW["jobs"][job]["steps"] if s.get("name") == name)

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "user.name=T", "-c", "user.email=t@example.org", *args],
                                       cwd=self.root, stderr=subprocess.STDOUT, text=True).strip()

    def shell(self, step, answer, **env):
        # The step's own text, with a python3 that gives the window's answer.
        stub = self.root / "bin/python3"
        stub.write_text(f"#!/bin/sh\necho \"$@\" >> '{self.root}/calls'\nexit {answer}\n")
        stub.chmod(0o755)
        return subprocess.run(["bash", "-e", "-c", step["run"]], cwd=self.root, capture_output=True, text=True,
                              env={**os.environ, "PATH": f"{self.root}/bin:{os.environ['PATH']}", **env})

    def test_triggers(self):
        on = WORKFLOW[True]  # YAML reads the key "on" as true
        self.assertEqual(on["push"], {"branches": ["main"]})
        self.assertTrue({"schedule", "workflow_dispatch", "repository_dispatch"} <= set(on))

    def test_the_publish_job_runs_only_on_an_open_answer(self):
        self.assertEqual(WORKFLOW["jobs"]["publish"]["needs"], "window")
        self.assertEqual(WORKFLOW["jobs"]["publish"]["if"], "needs.window.outputs.open == 'true'")
        for answer, rc, text in ((0, 0, "open=true\n"), (3, 0, "open=false\n"), (1, 1, ""), (2, 2, "")):
            out = self.root / f"out{answer}"
            out.touch()
            r = self.shell(self.step("window", "Ask whether publishing is open"), answer, GITHUB_OUTPUT=str(out))
            self.assertEqual((r.returncode, out.read_text()), (rc, text), r.stderr)

    def test_the_push_asks_again_and_obeys(self):
        self.git("init", "-q", "--bare", "origin.git")
        self.git("clone", "-q", "origin.git", "site")
        site = self.root / "site"
        for args in (("commit", "-q", "--allow-empty", "-m", "first"), ("push", "-q", "origin", "HEAD:gh-pages")):
            self.git("-C", str(site), *args)
        served = lambda: self.git("--git-dir", "origin.git", "rev-parse", "gh-pages")  # noqa: E731
        first = served()
        (site / "new").write_text("x")
        for answer, ok, moved in ((3, True, False), (1, False, False), (0, True, True)):
            r = self.shell(self.step("publish", "Publish"), answer)
            self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr)
            self.assertEqual(served() != first, moved, r.stdout + r.stderr)
            self.assertIn("scripts/publish_window.py", (self.root / "calls").read_text())
            if not moved:
                self.git("-C", str(site), "reset", "-q", "--soft", first)


if __name__ == "__main__":
    unittest.main()
