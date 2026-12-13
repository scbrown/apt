#!/usr/bin/env python3
"""A pruned rollback pin comes back as the exact bytes its signed index listed."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/restore_pool.py"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def make_key(home: pathlib.Path, uid: str) -> str:
    """A throwaway signing key in its own GNUPGHOME; returns its fingerprint."""
    home.mkdir(mode=0o700)
    env = dict(os.environ, GNUPGHOME=str(home))
    subprocess.run(["gpg", "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-gen-key", uid, "ed25519", "sign", "never"],
                   env=env, check=True, capture_output=True)
    out = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys"],
                         env=env, check=True, capture_output=True, text=True).stdout
    return re.search(r"^fpr:+([0-9A-F]{40}):", out, re.M).group(1)


@unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "gpg and gpgv are required")
class RestorePool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        self.home = self.base / "gnupg"
        self.fpr = make_key(self.home, "test signer <t@example.invalid>")
        self.keyring = self.base / "key.gpg"
        self.keyring.write_bytes(subprocess.run(
            ["gpg", "--batch", "--export", self.fpr], env=self.env(), check=True,
            capture_output=True).stdout)
        (self.base / "FINGERPRINT").write_text(self.fpr + "\n")
        self.site = self.base / "site"
        self.site.mkdir()
        self.git("init", "-q")
        self.deb_rel = "pool/canary/seeds/seeds_0.39.0-1_amd64.deb"
        self.deb_bytes = b"signed deb bytes\x00\x01"
        self.publish({self.deb_rel: self.deb_bytes})
        self.served = self.head()
        (self.site / self.deb_rel).unlink()
        self.publish({"pool/canary/seeds/seeds_0.42.0-1_amd64.deb": b"new"}, listed={"0.42.0-1"})

    def env(self, home=None):
        return dict(os.environ, GNUPGHOME=str(home or self.home))

    def git(self, *args):
        return subprocess.run(GIT + ["-C", str(self.site), *args], check=True,
                              capture_output=True, text=True).stdout

    def head(self):
        return self.git("rev-parse", "HEAD").strip()

    def publish(self, files, listed=None, home=None, packages_extra=b"", release_override=None):
        """Write pool files, a Packages entry for each, a Release, and sign InRelease."""
        entries = []
        for rel, data in files.items():
            (self.site / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.site / rel).write_bytes(data)
            version = rel.split("_")[1]
            if listed is None or version in listed:
                entries.append(f"Package: seeds\nVersion: {version}\nArchitecture: amd64\n"
                               f"Filename: {rel}\nSize: {len(data)}\n"
                               f"SHA256: {hashlib.sha256(data).hexdigest()}\n")
        packages = ("\n".join(entries)).encode()
        dists = self.site / "dists/canary"
        (dists / "main/binary-amd64").mkdir(parents=True, exist_ok=True)
        (dists / "main/binary-amd64/Packages").write_bytes(packages + packages_extra)
        release = release_override or (
            "Suite: canary\nSHA256:\n"
            f" {hashlib.sha256(packages).hexdigest()} {len(packages)} main/binary-amd64/Packages\n")
        (dists / "Release").write_text(release)
        subprocess.run(["gpg", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "",
                        "--clearsign", "-o", str(dists / "InRelease"), str(dists / "Release")],
                       env=self.env(home), check=True, capture_output=True)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "publish")

    def run_restore(self, commit=None, version="0.39.0-1", dry=False):
        policy = self.base / "retention.json"
        entry = {"version": version, "reason": "test", "restore_from": commit or self.served}
        policy.write_text(json.dumps({"keep": 3, "protect": {"canary/seeds": [entry]}}))
        argv = [sys.executable, str(SCRIPT), "--root", str(self.site), "--retention", str(policy),
                "--keyring", str(self.keyring), "--fingerprint-file", str(self.base / "FINGERPRINT")]
        return subprocess.run(argv + (["--dry-run"] if dry else []), capture_output=True, text=True)

    def test_restores_the_exact_signed_bytes(self):
        r = self.run_restore()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.site / self.deb_rel).read_bytes(), self.deb_bytes)
        self.assertIn(f"restored {self.deb_rel}", r.stdout)

    def test_a_present_matching_file_is_left_alone(self):
        self.run_restore()
        r = self.run_restore()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("restored", r.stdout)

    def test_refuses_an_index_signed_by_another_key(self):
        self.git("checkout", "-q", self.served)
        self.git("checkout", "-q", "-b", "forged")
        other = make_key(self.base / "other", "someone else <o@example.invalid>")
        self.assertNotEqual(other, self.fpr)
        (self.site / self.deb_rel).write_bytes(b"forged")
        self.publish({self.deb_rel: b"forged"}, home=self.base / "other")
        forged = self.head()
        (self.site / self.deb_rel).unlink()
        r = self.run_restore(commit=forged)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no good signature", r.stderr)
        self.assertFalse((self.site / self.deb_rel).exists())

    def test_refuses_packages_that_differ_from_the_signed_release(self):
        self.git("checkout", "-q", self.served)
        self.git("checkout", "-q", "-b", "tampered-packages")
        signed = (self.site / "dists/canary/InRelease").read_bytes()
        rel = (self.site / "dists/canary/Release").read_text()
        self.publish({self.deb_rel: self.deb_bytes}, release_override=rel, packages_extra=b"\n")
        (self.site / "dists/canary/InRelease").write_bytes(signed)
        self.git("commit", "-q", "--allow-empty", "-am", "keep the old signature over changed Packages")
        tampered = self.head()
        (self.site / self.deb_rel).unlink()
        r = self.run_restore(commit=tampered)
        self.assertEqual(r.returncode, 1)
        self.assertIn("differs from its signed Release", r.stderr)

    def test_refuses_pool_bytes_that_differ_from_the_signed_entry(self):
        self.git("checkout", "-q", self.served)
        self.git("checkout", "-q", "-b", "tampered-deb")
        (self.site / self.deb_rel).write_bytes(b"swapped after signing")
        self.git("commit", "-qam", "swap the deb only")
        swapped = self.head()
        (self.site / self.deb_rel).unlink()
        r = self.run_restore(commit=swapped)
        self.assertEqual(r.returncode, 1)
        self.assertIn("differs from the signed entry", r.stderr)
        self.assertFalse((self.site / self.deb_rel).exists())

    def test_refuses_a_served_file_that_differs_from_the_signed_entry(self):
        (self.site / self.deb_rel).write_bytes(b"something else")
        r = self.run_restore()
        self.assertEqual(r.returncode, 1)
        self.assertIn("served", r.stderr)
        self.assertEqual((self.site / self.deb_rel).read_bytes(), b"something else")

    def test_refuses_a_version_the_signed_index_never_listed(self):
        r = self.run_restore(version="0.38.0-1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("not in the signed canary index", r.stderr)

    def test_refuses_an_unreachable_or_short_commit(self):
        r = self.run_restore(commit="f" * 40)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not readable", r.stderr)
        self.assertEqual(self.run_restore(commit=self.served[:12]).returncode, 1)

    def test_dry_run_writes_nothing(self):
        r = self.run_restore(dry=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would restore", r.stdout)
        self.assertFalse((self.site / self.deb_rel).exists())


class ShippedPolicy(unittest.TestCase):
    def test_restore_records_name_a_full_commit(self):
        policy = json.loads((ROOT / "retention.json").read_text())
        records = [e for es in policy["protect"].values() for e in es if "restore_from" in e]
        self.assertTrue(records)
        for entry in records:
            self.assertRegex(entry["restore_from"], r"^[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
