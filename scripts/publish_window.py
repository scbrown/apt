#!/usr/bin/env python3
"""Say whether this run may change the served site now.

Exit 0: yes. Exit 3: no, Saturday pause. Exit 4: no, the run does not hold the
current main. Any other exit status is a failure and must not be read as "yes".

Nothing is published on Saturday from 09:00 to 13:00 UTC. After a push, the Pages
build and the 10 minute cache still delay what a host sees, so publishing stops
15 minutes earlier: the last change is visible everywhere before the pause.

An old run that is started again checks out its old commit. It would remove
versions by that commit's retention rules, so only the current main may publish.
"""
import argparse
import datetime
import re
import subprocess
import sys

SATURDAY = 5
CLOSES = datetime.time(8, 45)
OPENS = datetime.time(13, 0)


def is_open(now: datetime.datetime) -> bool:
    if now.tzinfo is None:
        raise ValueError("a time without a zone is refused")
    now = now.astimezone(datetime.timezone.utc)
    return not (now.weekday() == SATURDAY and CLOSES <= now.time() < OPENS)


def current_main() -> str:
    out = subprocess.run(["git", "ls-remote", "origin", "refs/heads/main"],
                         check=True, capture_output=True, text=True, timeout=60).stdout
    found = re.fullmatch(r"([0-9a-f]{40})\trefs/heads/main\n", out)
    if not found:
        raise SystemExit("UNKNOWN: cannot read the current main")
    return found[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="the commit this run was started for")
    commit = parser.parse_args().commit
    now = datetime.datetime.now(datetime.timezone.utc)
    if not is_open(now):
        print(f"{now:%a %Y-%m-%dT%H:%M:%SZ} publishing PAUSED until Saturday 13:00Z")
        return 3
    tip = current_main()
    if commit != tip:
        print(f"REFUSED: this run holds {commit}, main is {tip}")
        return 4
    print(f"{now:%a %Y-%m-%dT%H:%M:%SZ} publishing open for {commit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
