#!/usr/bin/env python3
"""Served-pool retention keeps newest versions, pins and indexed stable Seeds."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/prune_pool.py"


class PrunePool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)

    def deb(self, channel, pkg, ver, arch="amd64"):
        path = self.root / "pool" / channel / pkg / f"{pkg}_{ver}_{arch}.deb"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * 10)
        return path

    def run_prune(self, keep=2, protect=None, dry=False, per_package=None):
        policy = self.root / "retention.json"
        policy.write_text(json.dumps({"keep": keep, "protect": protect or {}, "keep_packages": per_package or {}}))
        argv = [sys.executable, str(SCRIPT), "--root", str(self.root), "--retention", str(policy)]
        return subprocess.run(argv + (["--dry-run"] if dry else []), capture_output=True, text=True)

    def test_keeps_newest_in_debian_order_across_arches(self):
        # 0.10.0 > 0.9.0 and 0.2.0-2 > 0.2.0-1: string order would get both wrong.
        for v in ("0.9.0", "0.10.0", "0.2.0-1", "0.2.0-2"):
            self.deb("stable", "tool", v, "amd64")
            self.deb("stable", "tool", v, "arm64")
        r = self.run_prune(keep=2)
        self.assertEqual(r.returncode, 0, r.stderr)
        left = sorted(p.name for p in (self.root / "pool/stable/tool").iterdir())
        self.assertEqual(left, ["tool_0.10.0_amd64.deb", "tool_0.10.0_arm64.deb",
                                "tool_0.9.0_amd64.deb", "tool_0.9.0_arm64.deb"])

    def test_protected_rollback_target_survives(self):
        for v in ("0.27.0-1", "0.28.0-1", "0.28.3-1", "0.29.0-1"):
            self.deb("canary", "seeds", v)
        r = self.run_prune(keep=2, protect={"canary/seeds": [{"version": "0.27.0-1"}]})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.root / "pool/canary/seeds/seeds_0.27.0-1_amd64.deb").exists())
        self.assertFalse((self.root / "pool/canary/seeds/seeds_0.28.0-1_amd64.deb").exists())

    def test_a_package_can_keep_another_number_of_versions(self):
        for pkg in ("big", "small"):
            for n in range(1, 6):
                self.deb("stable", pkg, f"1.{n}.0")
                self.deb("canary", pkg, f"1.{n}.0")
        r = self.run_prune(keep=4, per_package={"stable/big": 3},
                           protect={"stable/big": [{"version": "1.1.0"}]})
        self.assertEqual(r.returncode, 0, r.stderr)
        left = {g: sorted(p.name.split("_")[1] for p in (self.root / "pool" / g).iterdir())
                for g in ("stable/big", "stable/small", "canary/big")}
        # The pinned version stays in addition; the same name in another channel keeps the default.
        self.assertEqual(left["stable/big"], ["1.1.0", "1.3.0", "1.4.0", "1.5.0"])
        self.assertEqual(left["stable/small"], ["1.2.0", "1.3.0", "1.4.0", "1.5.0"])
        self.assertEqual(left["canary/big"], ["1.2.0", "1.3.0", "1.4.0", "1.5.0"])

    def test_bad_per_package_number_refuses_before_any_removal(self):
        paths = [self.deb("stable", "tool", f"1.{n}.0") for n in range(5)]
        for bad, message in (({"stable/tool": 1}, "keep < 2"), ({"stable/tol": 3}, "names no pool package: stable/tol")):
            r = self.run_prune(keep=2, per_package=bad)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(message, r.stderr)
            self.assertTrue(all(p.exists() for p in paths))

    def test_shipped_policy_keeps_at_least_the_releases_each_publish_builds(self):
        policy = json.loads((ROOT / "retention.json").read_text())
        workflow = (ROOT / ".github/workflows/publish.yml").read_text()
        built = int(workflow.split("--latest ")[1].split()[0])
        self.assertGreaterEqual(min([policy["keep"], *policy["keep_packages"].values()]), built)

    def test_missing_protected_version_refuses_before_any_removal(self):
        paths = [self.deb("canary", "seeds", v) for v in ("0.27.0-1", "0.28.0-1", "0.28.3-1", "0.29.0-1")]
        r = self.run_prune(keep=2, protect={"canary/seeds": [{"version": "0.26.0-1"}]})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSED protected version not in pool: canary/seeds 0.26.0-1", r.stderr)
        self.assertTrue(all(p.exists() for p in paths))

    @staticmethod
    def shipped_seeds_keep(policy):
        # The number the shipped policy really uses for this package, not the general one.
        return {"canary/seeds": policy["keep_packages"]["canary/seeds"]}

    def test_five_new_releases_keep_the_installed_and_the_next_version(self):
        policy = json.loads((ROOT / "retention.json").read_text())
        pins = {e["version"] for e in policy["protect"]["canary/seeds"]}
        self.assertIn("0.48.0-1", pins)
        for v in pins | {f"0.49.{n}-1" for n in range(5)}:
            self.deb("canary", "seeds", v)
        r = self.run_prune(keep=policy["keep"], per_package=self.shipped_seeds_keep(policy), protect={
            "canary/seeds": policy["protect"]["canary/seeds"]})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("remove pool/canary/seeds/seeds_0.49.0-1_amd64.deb", r.stdout)
        left = {p.name for p in (self.root / "pool/canary/seeds").iterdir()}
        self.assertEqual({f"seeds_{v}_amd64.deb" for v in pins} - left, set())

    def test_shipped_policy_covers_managed_amd64_rollbacks(self):
        policy = json.loads((ROOT / "retention.json").read_text())
        pairs = {
            (r["channel"], r["package"], r["installed"]["version"], r["previous"]["version"])
            for r in policy["managed"] if r["architecture"] == "amd64"
        }
        required = {
            ("canary", "seeds", "0.54.0-1", "0.53.0-1"),
            ("canary", "seeds", "0.47.3-1", "0.47.2-1"),
            ("canary", "seeds", "0.47.0-1", "0.44.3-1"),
            ("canary", "seeds", "0.44.3-1", "0.44.2-1"),
            ("canary", "seeds", "0.33.0-1", "0.32.0-1"),
            ("stable", "bobbin", "0.39.0-1", "0.38.7-1"),
            ("stable", "camayoc", "0.1.20-1", "0.1.17-1"),
            ("stable", "desire-path", "0.15.7-1", "0.15.6-1"),
            ("stable", "tambo", "0.19.18-1", "0.19.17-1"),
            ("stable", "yupana", "0.27.1-2", "0.27.0-2"),
        }
        self.assertEqual(required - pairs, set())
        self.assertEqual([p["version"] for p in policy["protect"]["stable/caboodle"]], ["0.3.5-1"])

    def test_shipped_policy_keeps_the_seeds_client_a_downstream_smoke_test_fetches(self):
        # A pruned pin is a 404 for a pinned-sha256 fetch, so the shipped policy must keep it
        # and must say why, so nobody drops it as "just a rollback target" when that moves.
        policy = json.loads((ROOT / "retention.json").read_text())
        entries = {e["version"]: e["reason"] for e in policy["protect"]["canary/seeds"]}
        self.assertIn("0.28.3-1", entries)
        self.assertIn("write-smoke", entries["0.28.3-1"])
        for v in set(entries) | {"0.28.0-1", "0.29.0-1", "0.29.1-1", "0.29.2-1"}:
            self.deb("canary", "seeds", v)
        r = self.run_prune(keep=policy["keep"], per_package=self.shipped_seeds_keep(policy),
                           protect={"canary/seeds": [{"version": v} for v in entries]})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.root / "pool/canary/seeds/seeds_0.28.3-1_amd64.deb").exists())

    def test_indexed_stable_seeds_survive(self):
        old = self.deb("stable", "seeds", "0.19.2-1")
        for v in ("0.20.0-1", "0.21.0-1", "0.22.0-1"):
            self.deb("stable", "seeds", v)
        d = self.root / "dists/stable/main/binary-amd64"
        d.mkdir(parents=True)
        (d / "Packages").write_text("Package: seeds\nVersion: 0.19.2-1\n"
                                    "Filename: pool/stable/seeds/seeds_0.19.2-1_amd64.deb\n\n")
        r = self.run_prune(keep=2)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(old.exists())
        self.assertFalse((self.root / "pool/stable/seeds/seeds_0.20.0-1_amd64.deb").exists())

    def test_dry_run_removes_nothing(self):
        paths = [self.deb("stable", "tool", v) for v in ("1.0.0", "1.1.0", "1.2.0")]
        r = self.run_prune(keep=2, dry=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would remove pool/stable/tool/tool_1.0.0_amd64.deb", r.stdout)
        self.assertTrue(all(p.exists() for p in paths))

    def test_refuses_unknown_file_and_tiny_keep(self):
        self.deb("stable", "tool", "1.0.0")
        (self.root / "pool/stable/tool/notes.deb").write_text("?")
        self.assertNotEqual(self.run_prune(keep=2).returncode, 0)
        (self.root / "pool/stable/tool/notes.deb").unlink()
        self.assertNotEqual(self.run_prune(keep=1).returncode, 0)
        self.assertTrue((self.root / "pool/stable/tool/tool_1.0.0_amd64.deb").exists())


class ManagedRetention(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root).decode().strip()

    def index(self):
        subprocess.run([sys.executable, str(ROOT / "scripts/index_repo.py"),
                        "--channel", "canary", "--root", str(self.root)], check=True,
                       capture_output=True)

    def build(self, version):
        control = self.root / "build/DEBIAN/control"
        control.parent.mkdir(parents=True, exist_ok=True)
        control.write_text(f"Package: tool\nVersion: {version}\nArchitecture: amd64\n"
                           "Maintainer: Test <test@example.org>\nDescription: test\n")
        deb = self.pool / f"tool_{version}_amd64.deb"
        subprocess.run(["dpkg-deb", "--build", str(self.root / "build"), str(deb)],
                       check=True, capture_output=True)
        return deb

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.pool = self.root / "pool/canary/tool"
        self.pool.mkdir(parents=True)
        self.git("init", "-q")
        self.old = self.build("1.8")
        self.previous = self.build("1.9")
        self.installed = self.build("1.10")
        self.index()
        self.git("add", "pool", "dists")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "snapshot")
        self.record = {
            "channel": "canary", "package": "tool", "architecture": "amd64",
            "commit": self.git("rev-parse", "HEAD"),
            "installed": {"version": "1.10", "sha256": hashlib.sha256(self.installed.read_bytes()).hexdigest()},
            "previous": {"version": "1.9", "sha256": hashlib.sha256(self.previous.read_bytes()).hexdigest()},
        }
        self.build("1.11")
        self.build("1.12")
        self.protect = {}

    def prune(self, *options):
        policy = self.root / "policy.json"
        policy.write_text(json.dumps({"keep": 2, "managed": [self.record], "protect": self.protect}))
        return subprocess.run([sys.executable, str(SCRIPT), "--root", str(self.root),
                               "--retention", str(policy), *options], capture_output=True, text=True)

    def test_restore_before_pruning_and_refuse_dropped_install(self):
        self.installed.unlink()
        self.previous.unlink()
        self.assertEqual(self.prune("--dry-run").returncode, 0)
        self.assertFalse(self.installed.exists())
        result = self.prune()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.old.exists())
        self.assertTrue(self.previous.exists())
        self.index()
        result = self.prune("--verify-index")
        self.assertEqual(result.returncode, 0, result.stderr)
        # Simulate a successful index build that omitted the installed package.
        saved = self.installed.read_bytes()
        self.installed.unlink()
        self.index()
        self.installed.write_bytes(saved)
        result = self.prune("--verify-index")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("managed index entry", result.stderr)

    def test_index_without_a_protected_version_is_refused(self):
        self.protect = {"canary/tool": [{"version": "1.8"}]}
        self.assertEqual(self.prune().returncode, 0)
        self.assertTrue(self.old.exists())
        self.index()
        result = self.prune("--verify-index")
        self.assertEqual(result.returncode, 0, result.stderr)
        # The index step can leave a package out although its file is there.
        saved = self.old.read_bytes()
        self.old.unlink()
        self.index()
        self.old.write_bytes(saved)
        result = self.prune("--verify-index")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("protected version not in the index: canary/tool 1.8", result.stderr)

    def test_corrupt_existing_or_restored_bytes_stop_pruning(self):
        self.previous.write_bytes(b"corrupt")
        self.assertIn("changed managed package", self.prune().stderr)
        self.previous.unlink()
        self.record["previous"]["sha256"] = "0" * 64
        self.assertIn("changed managed package", self.prune().stderr)
        self.assertFalse(self.previous.exists())
        self.assertTrue(self.old.exists())

    def test_refuse_changed_compressed_index(self):
        self.assertEqual(self.prune().returncode, 0)
        self.index()
        (self.root / "dists/canary/main/binary-amd64/Packages.gz").write_bytes(b"changed")
        result = self.prune("--verify-index")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Release mismatch", result.stderr)

    def test_intervening_debian_release_requires_review(self):
        self.build("1.10~rc1")
        self.assertIn("incorrect predecessor", self.prune().stderr)
        self.assertTrue(self.old.exists())


class ShippedSeedsRetention(unittest.TestCase):
    """The shipped seeds records, with stand-in packages, through three more releases."""
    INSTALL, FALLBACK = "0.54.0-1", "0.47.0-1"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.pool = self.root / "pool/canary/seeds"
        self.pool.mkdir(parents=True)
        shipped = json.loads((ROOT / "retention.json").read_text())
        self.records = [r for r in shipped["managed"]
                        if (r["channel"], r["package"], r["architecture"]) == ("canary", "seeds", "amd64")]
        self.policy = {"keep": shipped["keep"], "managed": self.records,
                       "keep_packages": {"canary/seeds": shipped["keep_packages"]["canary/seeds"]},
                       "protect": {"canary/seeds": shipped["protect"]["canary/seeds"]}}
        versions = {r[k]["version"] for r in self.records for k in ("installed", "previous")}
        versions |= {p["version"] for p in self.policy["protect"]["canary/seeds"]}
        # 0.52.0-1 has no record: it must go, or this test would prove nothing.
        for version in versions | {"0.52.0-1", "0.53.0-1", self.INSTALL}:
            self.build(version)
        self.index()
        git = ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org"]
        for args in (["init", "-q"], ["add", "pool", "dists"], ["commit", "-qm", "snapshot"]):
            subprocess.run(git + args, cwd=self.root, check=True)
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root).decode().strip()
        # The stand-ins have other bytes than the published packages: only these fields change.
        for record in self.records:
            record["commit"] = commit
            for key in ("installed", "previous"):
                deb = self.pool / f"seeds_{record[key]['version']}_amd64.deb"
                record[key]["sha256"] = hashlib.sha256(deb.read_bytes()).hexdigest()
        for version in ("0.55.0-1", "0.56.0-1", "0.57.0-1"):
            self.build(version)

    def build(self, version):
        control = self.root / "build/DEBIAN/control"
        control.parent.mkdir(parents=True, exist_ok=True)
        control.write_text(f"Package: seeds\nVersion: {version}\nArchitecture: amd64\n"
                           "Maintainer: Test <test@example.org>\nDescription: test\n")
        subprocess.run(["dpkg-deb", "--build", str(self.root / "build"),
                        str(self.pool / f"seeds_{version}_amd64.deb")], check=True, capture_output=True)

    def index(self):
        subprocess.run([sys.executable, str(ROOT / "scripts/index_repo.py"),
                        "--channel", "canary", "--root", str(self.root)], check=True, capture_output=True)

    def prune(self, *options):
        policy = self.root / "policy.json"
        policy.write_text(json.dumps(self.policy))
        return subprocess.run([sys.executable, str(SCRIPT), "--root", str(self.root),
                               "--retention", str(policy), *options], capture_output=True, text=True)

    def listed(self):
        self.index()
        packages = (self.root / "dists/canary/main/binary-amd64/Packages").read_text()
        return {line.split()[1] for line in packages.splitlines() if line.startswith("Version: ")}

    def test_three_new_releases_keep_the_install_and_its_fallback_listed(self):
        result = self.prune()
        self.assertEqual(result.returncode, 0, result.stderr)
        listed = self.listed()
        self.assertLessEqual({self.INSTALL, self.FALLBACK, "0.57.0-1"}, listed)
        self.assertNotIn("0.52.0-1", listed)
        result = self.prune("--verify-index")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_version_depends_on_its_own_record(self):
        for version in (self.INSTALL, self.FALLBACK):
            self.policy["managed"] = [r for r in self.records if r["installed"]["version"] != version]
            self.assertEqual(len(self.policy["managed"]), len(self.records) - 1)
            result = self.prune()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(version, self.listed())

    def test_the_fallback_cannot_be_named_as_the_closest_lower_version(self):
        record = next(r for r in self.records if r["installed"]["version"] == self.INSTALL)
        fallback = next(r for r in self.records if r["installed"]["version"] == self.FALLBACK)
        record["previous"] = fallback["installed"]
        self.assertIn("incorrect predecessor", self.prune().stderr)
        self.assertTrue((self.pool / "seeds_0.52.0-1_amd64.deb").exists())


if __name__ == "__main__":
    unittest.main()
