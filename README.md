# scbrown apt repository

Signed Debian packages for the Quipu tool stack: CABOODLE, Quipu, Bobbin,
Yupana, Seeds, Desire Path and Camayoc. Each package repackages the release payload a
tool's GitHub release published, after verifying them against that release's
own checksums. Nothing is rebuilt from source here.

## Install

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://scbrown.github.io/apt/key.gpg | sudo tee /etc/apt/keyrings/scbrown-stack.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/scbrown-stack.gpg] https://scbrown.github.io/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/scbrown-stack.list
sudo apt update
sudo apt install caboodle
```

Check the key fingerprint before trusting it:
`gpg --show-keys /etc/apt/keyrings/scbrown-stack.gpg` must print
`AB5625C5612F643BF76464DF0DC99924994EC959`.

## Channels and pinning

| Want | Command |
|---|---|
| Releases admitted to stable (default) | the `stable` line above |
| Prereleases, where a tool publishes them | replace `stable` with `nightly` |
| Stay on one version | `sudo apt install <tool>=<version>` then `sudo apt-mark hold <tool>` |
| Roll back | `sudo apt install <tool>=<previous version>` |

`apt-cache policy <tool>` shows the installed version, its channel and every
version still in the pool.

Architectures: amd64 for every package; arm64 where the tool publishes a Linux
arm64 release (Quipu, Bobbin, Seeds, Desire Path).

## How it publishes

`.github/workflows/publish.yml` runs on every push to `main`, on dispatch and on a
timer. GitHub starts the timer hours apart (5 h 45 min in the median, up to 20 h,
measured over 40 runs), so do not count on it. A merge is live only when the served
index shows it: allow about 5 minutes for the run and the Pages build, plus a cache
of up to 10 minutes.

Nothing is published on Saturday from 09:00 to 13:00 UTC, whatever starts the run;
publishing already stops at 08:45 so that the last change is visible everywhere in
time. The hours are in `scripts/publish_window.py`. A change merged in the pause
waits for the next run after 13:00; one is timed for 13:07, but GitHub may start it
late. A run inside the pause ends green with its `publish` job skipped. If the pause
begins during a run, that job is green too, with a warning, and `gh-pages` has no new
commit. So after 13:00, check the served index; if the change is not there and no run
is active, start the workflow once by hand.

Only a run that holds the current `main` may publish, because an older commit would
apply its old retention rules and could remove versions that are still needed. To
publish again, never use "Re-run" on an old run. Outside the pause, start a new run
on the current `main` instead: `gh workflow run publish.yml --ref main`.

- From `d3635f4d` onward, a run skips publication during the pause. Outside the pause
  it fails the initial check if its commit differs from the current `main`.
- **Runs from before `d3635f4d` do not check it. Do not re-run them**: GitHub uses the
  old workflow of that commit, so such a run can still publish with the old rules.

A green run without a new `gh-pages` commit is normal when nothing changed. Its log
then says `no new packages`.

Each run finds new releases listed in `tools.json`, verifies and repackages them,
regenerates the indexes and signs `InRelease` and `Release.gpg` with the repository key. A
refused checksum fails the run and publishes nothing for that tool.

Seeds stable releases additionally require an Ops-signed canary write-smoke
receipt for the exact package bytes. New unapproved Seeds packages are excluded. During explicitly empty
enrollment, exact previously published stable bytes remain available only after
verification against the prior signed index; other tools retain their release
path. Retention cannot promote a new version and must end before enrollment. The separate `canary` channel stages seeds candidates for the
approved canary host, not general installation. See [the admission contract](canary/README.md)
for enrollment, receipt format, rollback requirements and source-only controls.
No production canary trust key is enrolled in this change; activation remains
blocked pending approved enrollment and a real smoke.

## Runtime requirements and package ownership

Packaging revisions preserve existing pool files: for example, `1.0-1` adds
metadata without replacing the published `1.0` binary package. The builder
inspects each checksum-verified ELF for its architecture, interpreter,
`DT_NEEDED` libraries and version requirements without running it. It derives
`libc6` from the highest required GLIBC version and maps the currently qualified
GCC/C++ symbol families to `libgcc-s1 (>= 4.2)` and `libstdc++6 (>= 4.1.1)`.
Unknown libraries or symbol families refuse that build. Static executables do
not acquire an invented libc dependency. Building requires GNU `readelf` from
`binutils` as well as `dpkg-deb`.

This covers directly linked core libraries. Bobbin and Quipu can load ONNX at
runtime, which does not appear in `DT_NEEDED`; compatible ONNX versions, model
assets and optional integrations still need separate qualification. Core
metadata does not prove that those features work on every Debian or Ubuntu
release. In particular, an executable requiring GLIBC 2.39 cannot run on a
system providing an older libc merely because its architecture matches.

Packages install executables and relative aliases in `/usr/bin` and documents
in `/usr/share/doc/<package>`. Release documents alongside the executables are
copied unchanged when present. `README.package` records the release checksum
and missing-document limitations; it does not substitute a current source-tree
license for an older release. No service, state directory, conffile or maintainer
script is installed. Installation, upgrade and removal do not activate services
or delete application state in the user's home directory.

APT owns the installed executable and its aliases (`qp`, `hank`, and the Tambo
`caboodle` command). Use APT to update, pin, downgrade or remove those packages.
Check `command -v <command>` and `dpkg-query -S <resolved-path>` when an older
user-installed binary shadows `/usr/bin`; package installation does not delete
that user file or rewrite PATH. Tambo's APT ownership checks delegate updates to
the package manager rather than replacing a package-owned executable.

The existing CI transition fixture uses a private dpkg root with the runner's
installed dependency metadata. It checks package ownership and alias transitions;
it is not a clean target-distribution lifecycle or ONNX compatibility proof.

`tests/disposable-lifecycle.sh` is a separate opt-in fixture for an explicitly
admitted disposable root container. It requires a local fixture repository,
old/new revisions and a throwaway signing key. It exercises actual APT hold,
upgrade, downgrade, remove, reinstall and purge, with dpkg ownership, alias,
user-state and PATH-shadow checks. Its admitted CI lane uses Debian 13 and Ubuntu 24.04 amd64 containers; other
targets and architectures require separately recorded coverage.

To prepare the fixture without installing anything, build candidates into a
private pool, then run `python3 tests/prepare-lifecycle-fixture.py --pool <pool>
--site <new-directory>`. It verifies the published InRelease signature, signed
index hashes and old DEB hashes, checks that each candidate sorts above its
baseline, rejects maintainer scripts, and signs a private **canary** suite using
a throwaway key. CI uses test-only `+lifecycle<run-id>` packaging revisions and
builds Seeds through the existing canary channel. This fixture does not admit
Seeds to stable or create a canary smoke attestation. The key is deleted after
signing. No production signing material is used. `.github/workflows/lifecycle.yml` runs on same-repository pull requests with
read-only permissions. It resolves and records the Debian 13 and Ubuntu 24.04
image digests, uses those exact images on GitHub-hosted amd64 runners, and
retains only logs and image identity as CI artifacts. It uploads no package
archive or signing material. ARM runtime qualification remains separate.

Camayoc is packaged from its checksum-verified source release: the reviewed
standard-library-only `camayoc_cli` module and bundled definitions/primer are
installed as Python package data, with isolated `/usr/bin/python3 -I` entrypoints
for `cy` and `camayoc`. No setup hooks run and no service, enrollment or graph
write occurs during package installation. Python 3.10 or later is required.

## Served versions

The pool keeps the newest `keep` versions of each package. `keep_packages` in
`retention.json` sets another number for one `<channel>/<package>`; the large
packages keep 3, so that the site stays under its size limit. Do not go below 3:
each publish builds the newest 3 releases again when they are missing. Managed
and protected versions are kept in addition.

## Managed rollback inventory

Before rolling out a version, add a reviewed entry to `managed` in
`retention.json` for each channel, package, architecture and installed version.
Keep overlapping entries during upgrades. Remove an entry only after the last
installation has moved off that version. Use the full `gh-pages` commit from
a verified publication containing both versions and copy the DEB SHA256 values
from its Packages index. Record the greatest strictly lower Debian version as
`previous`. A closer release in the pool requires a policy update.

The publish workflow restores missing DEBs from that snapshot before
pruning. It refuses changed bytes or incomplete index coverage, including
packages excluded by stable admission. The existing Pages size limit still
applies. To correct a bad inventory change, restore the last reviewed entries
while retaining all active installs. The run that this merge starts signs and
publishes the result; in the Saturday pause, the next run after it does. For a
package rollback, select the recorded previous version from the same signed
channel.
