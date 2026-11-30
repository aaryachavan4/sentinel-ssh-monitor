#!/usr/bin/env python3
"""
Sentinel - SSH brute-force detector for Linux auth logs.

Reads an sshd auth log (e.g. /var/log/auth.log), finds IPs with too many
failed logins in a short time window, and prints alerts with evidence.

Detection rule (v1):
    THRESHOLD or more failed SSH logins from the same IP
    within WINDOW seconds  ->  ALERT
    ...and if that IP then logs in successfully -> severity HIGH
"""

import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime

# --- Log line patterns -------------------------------------------------------

# Classic syslog timestamp:  "Nov 30 18:01:02 host sshd[123]: ..."
SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
# ISO timestamp (newer Ubuntu/Debian): "2026-11-30T18:01:02.123456+01:00 host sshd[123]: ..."
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\S*\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$")

# "Failed password for root from 1.2.3.4 port 22 ssh2"
# "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
# "Accepted password for alice from 1.2.3.4 port 22 ssh2"
ACCEPTED = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")


@dataclass
class Event:
    time: datetime
    kind: str        # "failed" or "accepted"
    ip: str
    user: str
    line: str


@dataclass
class Alert:
    ip: str
    severity: str            # "MEDIUM" or "HIGH"
    failures: int
    first_seen: str
    last_seen: str
    window_seconds: int
    users_tried: list
    successful_login_after: bool
    evidence: list = field(default_factory=list)


# --- Parsing -----------------------------------------------------------------

def parse_timestamp(ts: str, year: int) -> datetime:
    if "T" in ts:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S")
    # syslog lines have no year, so we supply one
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: int):
    """Turn one log line into an Event, or None if it's not an SSH login line."""
    line = line.rstrip("\n")
    m = SYSLOG_TS.match(line) or ISO_TS.match(line)
    if not m:
        return None
    msg = m.group("msg")
    for kind, pattern in (("failed", FAILED), ("accepted", ACCEPTED)):
        hit = pattern.search(msg)
        if hit:
            return Event(parse_timestamp(m.group("ts"), year), kind, hit.group("ip"), hit.group("user"), line)
    return None


def parse_log(lines, year: int):
    events = [e for e in (parse_line(l, year) for l in lines) if e]
    events.sort(key=lambda e: e.time)
    return events


# --- Detection ---------------------------------------------------------------

def detect(events, threshold: int = 5, window: int = 60):
    """Sliding window per IP. Each burst of failures produces one alert."""
    failures_by_ip, accepted_by_ip = {}, {}
    for e in events:
        target = failures_by_ip if e.kind == "failed" else accepted_by_ip
        target.setdefault(e.ip, []).append(e)

    alerts = []
    for ip, fails in failures_by_ip.items():
        i = 0
        while i < len(fails):
            # find how far a window starting at fails[i] reaches
            j = i
            while j + 1 < len(fails) and (fails[j + 1].time - fails[i].time).total_seconds() <= window:
                j += 1
            count = j - i + 1
            if count >= threshold:
                burst = fails[i:j + 1]
                # did this IP get in after the attack started?
                got_in = any(a.time >= burst[0].time for a in accepted_by_ip.get(ip, []))
                alerts.append(Alert(
                    ip=ip,
                    severity="HIGH" if got_in else "MEDIUM",
                    failures=count,
                    first_seen=burst[0].time.isoformat(sep=" "),
                    last_seen=burst[-1].time.isoformat(sep=" "),
                    window_seconds=window,
                    users_tried=sorted({e.user for e in burst}),
                    successful_login_after=got_in,
                    evidence=[e.line for e in burst],
                ))
                i = j + 1          # skip past this burst so we don't re-alert on it
            else:
                i += 1
    alerts.sort(key=lambda a: (a.severity != "HIGH", a.first_seen))
    return alerts


# --- Output ------------------------------------------------------------------

def print_report(alerts, events, max_evidence: int = 3):
    fails = sum(e.kind == "failed" for e in events)
    print(f"Sentinel: scanned {len(events)} SSH events ({fails} failed logins)")
    if not alerts:
        print("No suspicious activity detected.")
        return
    print(f"{len(alerts)} alert(s):\n")
    for a in alerts:
        print(f"[{a.severity}] Brute-force suspected from {a.ip}")
        print(f"  Failed logins : {a.failures} in <= {a.window_seconds}s")
        print(f"  Time range    : {a.first_seen} -> {a.last_seen}")
        print(f"  Users tried   : {', '.join(a.users_tried)}")
        if a.successful_login_after:
            print("  !! Successful login from this IP after the failures !!")
        print("  Evidence:")
        for line in a.evidence[:max_evidence]:
            print(f"    {line}")
        if len(a.evidence) > max_evidence:
            print(f"    ... ({len(a.evidence) - max_evidence} more)")
        print()


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect SSH brute-force attempts in Linux auth logs.")
    p.add_argument("logfile", nargs="?", default="/var/log/auth.log", help="auth log to scan (default: /var/log/auth.log)")
    p.add_argument("-t", "--threshold", type=int, default=5, help="failed logins needed to alert (default: 5)")
    p.add_argument("-w", "--window", type=int, default=60, help="time window in seconds (default: 60)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps (default: current)")
    p.add_argument("--json", action="store_true", help="output alerts as JSON")
    args = p.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            events = parse_log(f, args.year)
    except PermissionError:
        sys.exit(f"Permission denied reading {args.logfile} - try running with sudo.")
    except FileNotFoundError:
        sys.exit(f"Log file not found: {args.logfile}")

    alerts = detect(events, args.threshold, args.window)
    if args.json:
        print(json.dumps([asdict(a) for a in alerts], indent=2))
    else:
        print_report(alerts, events)
    return 1 if alerts else 0   # non-zero exit when alerts fire (handy for cron/scripts)


if __name__ == "__main__":
    sys.exit(main())
