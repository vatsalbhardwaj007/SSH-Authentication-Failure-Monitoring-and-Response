"""Report repeated SSH authentication failures in ISO-timestamped OpenSSH logs."""

import argparse
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from ipaddress import ip_address
from pathlib import Path


FAILURE = re.compile(
    r"^(?P<time>\S+)\s+.*?\bsshd(?:-session)?(?:\[\d+\])?: "
    r"Failed (?:password|publickey) for (?:invalid user )?"
    r"(?P<account>.+?) from (?P<source>\S+) port \d+\b"
)


def read_failures(lines):
    events = []
    for line in lines:
        match = FAILURE.search(line)
        if match is None:
            continue
        try:
            timestamp = datetime.fromisoformat(match["time"])
            source = ip_address(match["source"])
        except ValueError as error:
            raise ValueError(f"Invalid timestamp or IP in failure record: {line.strip()}") from error
        if timestamp.utcoffset() is None:
            raise ValueError(f"Missing timezone in timestamp: {match['time']}")
        events.append((timestamp, str(source), match["account"]))
    return sorted(events)


def report(events, threshold, duration):
    recent = defaultdict(deque)
    alerts = 0
    print(f"Parsed {len(events)} SSH authentication failure(s).")
    for timestamp, source, account in events:
        print(f"{timestamp.isoformat()}  failure  {source}  {account}")
        window = recent[source]
        while window and timestamp - window[0] > duration:
            window.popleft()
        window.append(timestamp)
        if len(window) == threshold:
            alerts += 1
            print(f"  ALERT: {source} reached {threshold} failures since {window[0].isoformat()}")
    print(f"Alerts: {alerts}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="Text export of OpenSSH logs with ISO timestamps")
    parser.add_argument("--threshold", type=int, default=5, help="Failures per source (default: 5)")
    parser.add_argument("--minutes", type=int, default=2, help="Window length in minutes (default: 2)")
    args = parser.parse_args()
    if args.threshold < 1 or args.minutes < 1:
        parser.error("--threshold and --minutes must be positive")
    try:
        with args.log.open(encoding="utf-8") as log:
            events = read_failures(log)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    report(events, args.threshold, timedelta(minutes=args.minutes))


if __name__ == "__main__":
    main()
