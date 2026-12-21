#!/usr/bin/env python3
"""Bound the served pool: keep the newest versions of each package, plus pins.

GitHub Pages refuses a site artifact over 1 GB. The pool only ever grew (every
release of every tool, both arches), so the served tree reached 3.6 GB and the
Pages deploy began to fail, freezing the served index fleet-wide (aegis-g68w.19).

Retention, per pool/<channel>/<package>/:
  * the newest `keep` versions (Debian version order), all arches;
  * reviewed managed installs and their immediate predecessors;
  * every version named in retention.json "protect" (declared rollback targets);
  * every .deb the current signed stable index lists for Seeds, because the
    indexer's stable retention refuses when one of those exact files is missing.
Everything else is removed from the working tree only. The bytes remain in the
gh-pages history; nothing here rewrites history or touches signatures.
"""
import argparse
import email.parser
import functools
import gzip
import hashlib
import json
import pathlib
import re
import subprocess
import sys

from index_repo import ARCHES, release_hashes, single

DEB = re.compile(r"^(?P<pkg>[a-z0-9][a-z0-9+.-]*)_(?P<ver>[0-9][A-Za-z0-9.+~:-]*)_(?P<arch>[a-z0-9]+)\.deb$")


def compare(a: str, b: str) -> int:
    if a == b:
        return 0
    for op, result in (("lt", -1), ("eq", 0)):
        rc = subprocess.run(["dpkg", "--compare-versions", a, op, b], check=False).returncode
        if rc == 0:
            return result
        if rc != 1:
            raise SystemExit("REFUSED invalid Debian version comparison")
    return 1


def entries(data, package):
    for block in data.decode().split("\n\n"):
        if block.strip():
            entry = email.parser.Parser().parsestr(block)
            if single(entry, "Package") == package:
                yield entry


def check_row(rows, version, arch, filename, digest, size):
    matches = [row for row in rows if single(row, "Version") == version]
    if len(matches) != 1 or any(single(matches[0], key) != value for key, value in {
        "Architecture": arch, "Filename": filename, "SHA256": digest, "Size": str(size)
    }.items()):
        raise SystemExit(f"REFUSED missing or inconsistent managed index entry {filename}")


def checked_index(root, channel, arch, commit):
    """Read the historical or freshly generated index covered by Release."""
    if commit:
        subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"], cwd=root, check=True)

    def read(name):
        path = f"dists/{channel}/{name}"
        if commit:
            return subprocess.check_output(["git", "show", f"{commit}:{path}"], cwd=root)
        return (root / path).read_bytes()

    release = email.parser.Parser().parsestr(read("Release").decode())
    if single(release, "Suite") != channel:
        raise SystemExit(f"REFUSED incorrect suite for {channel}")
    hashes = release_hashes(release)
    index = f"main/binary-{arch}/Packages"
    data = read(index)
    compressed = read(index + ".gz")
    for name, blob in ((index, data), (index + ".gz", compressed)):
        if hashes.get(name) != (len(blob), hashlib.sha256(blob).hexdigest()):
            raise SystemExit(f"REFUSED Release mismatch for {channel}/{name}")
    if gzip.decompress(compressed) != data:
        raise SystemExit(f"REFUSED inconsistent compressed index {index}")
    return data


def managed_pins(root, inventory, verify, dry):
    """Check reviewed rollback pairs against immutable Pages history or final indexes."""
    if not isinstance(inventory, list) or not inventory:
        raise SystemExit("REFUSED empty managed inventory")
    pins = {}
    seen = set()
    for record in inventory:
        channel, package, arch = record["channel"], record["package"], record["architecture"]
        commit = record["commit"]
        installed, previous = record["installed"], record["previous"]
        version = installed["version"]
        for pin in (installed, previous):
            name = f"{package}_{pin['version']}_{arch}.deb"
            if (not isinstance(pin["version"], str) or not DEB.fullmatch(name)
                    or not re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])):
                raise SystemExit("REFUSED invalid managed version or digest")
        if (channel not in ("canary", "stable", "nightly") or arch not in ARCHES
                or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", package)
                or not re.fullmatch(r"[0-9a-f]{40}", commit)):
            raise SystemExit("REFUSED invalid managed package or source")
        group = f"{channel}/{package}"
        identity = (group, arch, version)
        if identity in seen:
            raise SystemExit(f"REFUSED duplicate managed install {identity}")
        seen.add(identity)
        directory = root / "pool" / group
        data = checked_index(root, channel, arch, None if verify else commit)
        rows = list(entries(data, package))
        versions = {single(row, "Version") for row in rows}
        for path in directory.glob(f"*_{arch}.deb"):
            match = DEB.fullmatch(path.name)
            if match and match["pkg"] == package:
                versions.add(match["ver"])
        lower = [v for v in versions if compare(v, version) < 0]
        if not lower or max(lower, key=functools.cmp_to_key(compare)) != previous["version"]:
            raise SystemExit(f"REFUSED incorrect predecessor for {identity}")
        for pin in (installed, previous):
            v, digest = pin["version"], pin["sha256"]
            name = f"{package}_{v}_{arch}.deb"
            path = directory / name
            filename = path.relative_to(root).as_posix()
            if path.resolve() != root.resolve() / filename:
                raise SystemExit(f"REFUSED unsafe managed path {filename}")
            missing = not path.exists()
            if missing and not verify:
                blob = subprocess.check_output(["git", "show", f"{commit}:{filename}"], cwd=root)
            else:
                blob = path.read_bytes()
            if hashlib.sha256(blob).hexdigest() != digest:
                raise SystemExit(f"REFUSED changed managed package {filename}")
            check_row(rows, v, arch, filename, digest, len(blob))
            if missing:
                print(("would restore " if dry else "restore ") + filename)
                if not dry:
                    directory.mkdir(parents=True, exist_ok=True)
                    with path.open("xb") as output:
                        output.write(blob)
            pins.setdefault(group, set()).add(v)
    return pins


def indexed_stable_seeds(root: pathlib.Path) -> set[str]:
    keep = set()
    for packages in (root / "dists/stable/main").glob("binary-*/Packages"):
        for block in packages.read_text().split("\n\n"):
            if not block.strip():
                continue
            entry = email.parser.Parser().parsestr(block)
            if entry.get("Package") == "seeds" and entry.get("Filename"):
                keep.add(entry["Filename"])
    return keep


def plan(root: pathlib.Path, keep: int, protect: dict[str, list[str]]):
    pool = root / "pool"
    pinned_files = indexed_stable_seeds(root)
    removals, kept, missing_pins = [], [], []
    for group in sorted(p for p in pool.glob("*/*") if p.is_dir()):
        name = group.relative_to(pool).as_posix()  # "<channel>/<package>"
        debs = {}
        for deb in group.glob("*.deb"):
            m = DEB.match(deb.name)
            if not m:
                raise SystemExit(f"REFUSED unrecognised pool file {deb}")
            debs.setdefault(m["ver"], []).append(deb)
        order = sorted(debs, key=functools.cmp_to_key(compare))
        wanted = set(order[-keep:]) | set(protect.get(name, []))
        missing_pins += [f"{name} {v}" for v in protect.get(name, []) if v not in debs]
        for version in order:
            for deb in sorted(debs[version]):
                rel = deb.relative_to(root).as_posix()
                (kept if version in wanted or rel in pinned_files else removals).append(deb)
    return removals, kept, missing_pins


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, required=True, help="site root containing pool/ and dists/")
    parser.add_argument("--retention", type=pathlib.Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--verify-index", action="store_true", help="check final managed coverage without restoring")
    args = parser.parse_args()
    policy = json.loads(args.retention.read_text())
    keep = int(policy["keep"])
    if keep < 2:
        raise SystemExit("REFUSED keep < 2 leaves no rollback version")
    protect = {k: [p["version"] for p in v] for k, v in policy.get("protect", {}).items()}
    managed = {}
    if args.verify_index or "managed" in policy:
        managed = managed_pins(args.root, policy["managed"], args.verify_index, args.dry_run)
    if args.verify_index:
        return 0
    for group, versions in managed.items():
        protect.setdefault(group, []).extend(versions)
    removals, kept, missing = plan(args.root, keep, protect)
    for pin in missing:
        # A pin absent from the pool is reported, never fabricated or fatal: it may
        # predate this repository or already be absent upstream.
        print(f"WARN protected version not in pool: {pin}", file=sys.stderr)
    freed = sum(d.stat().st_size for d in removals)
    total = freed + sum(d.stat().st_size for d in kept)
    for deb in removals:
        print(("would remove " if args.dry_run else "remove ") + deb.relative_to(args.root).as_posix())
        if not args.dry_run:
            deb.unlink()
    print(f"pool: kept {len(kept)} debs, {'would remove' if args.dry_run else 'removed'} "
          f"{len(removals)} ({freed} of {total} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
