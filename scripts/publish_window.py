#!/usr/bin/env python3
"""Say whether the served site may change now: exit 0 yes, exit 3 no.

Nothing is published on Saturday from 09:00 to 13:00 UTC. After a push, the Pages
build and the 10 minute cache still delay what a host sees, so publishing stops
15 minutes earlier: the last change is visible everywhere before the pause.
Any other exit status is a failure and must not be read as "open".
"""
import argparse
import datetime
import sys

SATURDAY = 5
CLOSES = datetime.time(8, 45)
OPENS = datetime.time(13, 0)


def is_open(now: datetime.datetime) -> bool:
    if now.tzinfo is None:
        raise ValueError("a time without a zone is refused")
    now = now.astimezone(datetime.timezone.utc)
    return not (now.weekday() == SATURDAY and CLOSES <= now.time() < OPENS)


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    now = datetime.datetime.now(datetime.timezone.utc)
    allowed = is_open(now)
    print(f"{now:%a %Y-%m-%dT%H:%M:%SZ} publishing {'open' if allowed else 'PAUSED until Saturday 13:00Z'}")
    return 0 if allowed else 3


if __name__ == "__main__":
    sys.exit(main())
