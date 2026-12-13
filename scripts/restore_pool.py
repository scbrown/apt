#!/usr/bin/env python3
"""Put a pruned, still-protected rollback package back into the served pool.

A protected version (retention.json "protect") that has already left the pool
is only a WARN for prune_pool.py: protection keeps bytes, it cannot bring
them back. A protect entry may name the gh-pages commit that last served it:

    {"version": "0.39.0-1", "reason": "...", "restore_from": "<40-hex gh-pages commit>"}

For that commit and the entry's channel, every architecture's Packages file
must be listed in the channel's InRelease, and that InRelease must carry a
good signature from the repository key (key.gpg, FINGERPRINT). Each .deb that
the signed Packages lists for the package and version, and that is missing
from site/pool, is read from the same commit and written only if its SHA-256
and size equal the signed entry. These are the bytes the signed index already
served, so this restores published history. It never builds, re-signs or
invents a package, and it trusts no hash typed into the policy. The normal
index-and-sign step then lists them again.

Exit status: 0 when every listed file is present or restored; 1 when any is
REFUSED. Nothing is written for a refused version.
"""
import argparse
import email.parser
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

COMMIT = re.compile(r"^[0-9a-f]{40}$")
DEB = re.compile(r"^pool/(?P<channel>[a-z]+)/(?P<pkg>[a-z0-9][a-z0-9+.-]*)/[^/]+\.deb$")


class Refused(Exception):
    pass


def git_bytes(site: pathlib.Path, commit: str, path: str) -> bytes:
    def show():
        return subprocess.run(["git", "-C", str(site), "show", f"{commit}:{path}"],
                              capture_output=True, check=False)
    result = show()
    if result.returncode != 0:
        # A shallow or partial checkout may lack the commit: fetch exactly it.
        subprocess.run(["git", "-C", str(site), "fetch", "-q", "origin", commit],
                       capture_output=True, check=False)
        result = show()
    if result.returncode != 0:
        raise Refused(f"{path} not readable at {commit}")
    return result.stdout


def signed_release(site, commit, channel, keyring, fingerprint) -> str:
    """The Release text of <channel> at <commit>, if InRelease has a good signature."""
    inrelease = git_bytes(site, commit, f"dists/{channel}/InRelease")
    with tempfile.TemporaryDirectory() as tmp:
        src, out = pathlib.Path(tmp) / "InRelease", pathlib.Path(tmp) / "Release"
        src.write_bytes(inrelease)
        result = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(keyring),
                                 "--output", str(out), str(src)],
                                capture_output=True, text=True, check=False)
        signers = re.findall(r"^\[GNUPG:\] VALIDSIG ([0-9A-F]{40})", result.stdout, re.M)
        if result.returncode != 0 or fingerprint not in signers:
            raise Refused(f"dists/{channel}/InRelease at {commit} has no good signature by {fingerprint}")
        return out.read_text()


def listed_debs(site, commit, channel, release, package, version):
    """(Filename, SHA256, Size) of each signed Packages entry for package=version."""
    sums = {}
    in_sha256 = False
    for line in release.splitlines():
        if not line.startswith(" "):
            in_sha256 = line.strip() == "SHA256:"
            continue
        if in_sha256:
            digest, size, name = line.split()
            sums[name] = (digest, int(size))
    found = []
    for name, (digest, size) in sorted(sums.items()):
        if not re.fullmatch(r"main/binary-[a-z0-9]+/Packages", name):
            continue
        data = git_bytes(site, commit, f"dists/{channel}/{name}")
        if hashlib.sha256(data).hexdigest() != digest or len(data) != size:
            raise Refused(f"dists/{channel}/{name} at {commit} differs from its signed Release")
        for block in data.decode().split("\n\n"):
            entry = email.parser.Parser().parsestr(block)
            if entry.get("Package") == package and entry.get("Version") == version:
                found.append((entry["Filename"], entry["SHA256"], int(entry["Size"])))
    if not found:
        raise Refused(f"{package} {version} is not in the signed {channel} index at {commit}")
    return found


def restore(site, policy, keyring, fingerprint, dry_run=False) -> int:
    refused = 0
    for group, entries in sorted(policy.get("protect", {}).items()):
        channel, _, package = group.partition("/")
        for entry in entries:
            commit = entry.get("restore_from")
            if commit is None:
                continue
            version = entry.get("version", "")
            try:
                if not COMMIT.fullmatch(commit):
                    raise Refused("restore_from must be a full 40-hex gh-pages commit")
                release = signed_release(site, commit, channel, keyring, fingerprint)
                plan = []
                for filename, digest, size in listed_debs(site, commit, channel, release, package, version):
                    m = DEB.fullmatch(filename)
                    if not m or (m["channel"], m["pkg"]) != (channel, package):
                        raise Refused(f"signed entry {filename} is outside pool/{group}")
                    target = site / filename
                    if target.exists():
                        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                            raise Refused(f"served {filename} differs from the signed entry")
                        continue
                    data = git_bytes(site, commit, filename)
                    if hashlib.sha256(data).hexdigest() != digest or len(data) != size:
                        raise Refused(f"{filename} at {commit} differs from the signed entry")
                    plan.append((target, data, filename))
            except Refused as error:
                print(f"REFUSED {group} {version}: {error}", file=sys.stderr)
                refused += 1
                continue
            for target, data, filename in plan:
                if dry_run:
                    print(f"would restore {filename} from {commit[:12]}")
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                print(f"restored {filename} from {commit[:12]} (signed index entry verified)")
    return 1 if refused else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=pathlib.Path, required=True, help="the gh-pages checkout")
    parser.add_argument("--retention", type=pathlib.Path, required=True)
    parser.add_argument("--keyring", type=pathlib.Path, default=pathlib.Path("key.gpg"))
    parser.add_argument("--fingerprint-file", type=pathlib.Path, default=pathlib.Path("FINGERPRINT"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    policy = json.loads(args.retention.read_text())
    fingerprint = args.fingerprint_file.read_text().strip()
    return restore(args.root, policy, args.keyring.resolve(), fingerprint, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
