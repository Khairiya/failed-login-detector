#!/usr/bin/env python3
"""Failed-login detector: finds brute-force attempts and likely compromises in SSH auth logs.

Rules:
  1. Brute force   - an IP with many failed logins inside a short window.
  2. Compromise    - an IP with failed logins followed by a SUCCESSFUL login (HIGH severity).
  3. New account   - user accounts created in the log; HIGH if created soon after a compromise.

Usage:
    python detector.py sample_data/auth.log --year 2026
    python detector.py sample_data/auth.log --threshold 3 --window 5
"""
import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime, timedelta

TS = r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"

# e.g. "... sshd[1589]: Failed password for invalid user admin from 185.220.101.44 port 41920 ssh2"
FAILED_RE = re.compile(
    TS + r"sshd\[\d+\]:\s+Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
# e.g. "... sshd[1602]: Accepted password for root from 45.33.32.156 port 58211 ssh2"
ACCEPTED_RE = re.compile(
    TS + r"sshd\[\d+\]:\s+Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.]+)"
)
# e.g. "... useradd[1645]: new user: name=backup_svc, UID=1005, ..."
USERADD_RE = re.compile(TS + r"useradd\[\d+\]:\s+new user: name=(?P<user>[^,\s]+)")

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
FIELDS = ["severity", "rule", "ip", "user", "failures", "first_seen", "last_seen", "details"]


def parse_log(path, year):
    """Return a time-sorted list of events: failed logins, accepted logins, new accounts."""
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            for kind, regex in (("failed", FAILED_RE), ("accepted", ACCEPTED_RE), ("useradd", USERADD_RE)):
                m = regex.match(line)
                if m:
                    # auth logs have no year, so we supply one
                    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
                    events.append({"type": kind, "ts": ts, "ip": m.groupdict().get("ip"),
                                   "user": m["user"], "method": m.groupdict().get("method")})
                    break
    return sorted(events, key=lambda e: e["ts"])


def fmt(ts):
    return ts.isoformat(sep=" ")


def rule_bruteforce(events, threshold, window_minutes):
    """Flag IPs with >= threshold failures inside any sliding time window."""
    by_ip = defaultdict(list)
    for e in events:
        if e["type"] == "failed":
            by_ip[e["ip"]].append(e)

    window = timedelta(minutes=window_minutes)
    findings = []
    for ip, attempts in by_ip.items():
        start, best = 0, 0
        for end in range(len(attempts)):
            while attempts[end]["ts"] - attempts[start]["ts"] > window:
                start += 1
            best = max(best, end - start + 1)
        if best >= threshold:
            users = {a["user"] for a in attempts}
            findings.append({
                "severity": "MEDIUM", "rule": "brute_force", "ip": ip, "user": ", ".join(sorted(users)),
                "failures": len(attempts), "first_seen": fmt(attempts[0]["ts"]), "last_seen": fmt(attempts[-1]["ts"]),
                "details": f"{best} failures within {window_minutes} min across {len(users)} username(s)",
            })
    return findings


def rule_compromise(events, min_failures, window_minutes):
    """Flag IPs that failed to log in and then succeeded shortly afterwards."""
    window = timedelta(minutes=window_minutes)
    findings = []
    for e in events:
        if e["type"] != "accepted":
            continue
        prior = [f for f in events
                 if f["type"] == "failed" and f["ip"] == e["ip"] and timedelta(0) <= e["ts"] - f["ts"] <= window]
        if len(prior) >= min_failures:
            findings.append({
                "severity": "HIGH", "rule": "failed_then_success", "ip": e["ip"], "user": e["user"],
                "failures": len(prior), "first_seen": fmt(prior[0]["ts"]), "last_seen": fmt(e["ts"]),
                "details": f"{len(prior)} failures then successful {e['method']} login as '{e['user']}'"
                           " - possible compromise",
                "_login_ts": e["ts"],
            })
    return findings


def rule_new_accounts(events, compromises, persistence_minutes):
    """List accounts created in the log; escalate if created soon after a suspected compromise."""
    window = timedelta(minutes=persistence_minutes)
    findings = []
    for e in events:
        if e["type"] != "useradd":
            continue
        after = [c for c in compromises if timedelta(0) <= e["ts"] - c["_login_ts"] <= window]
        if after:
            c = after[0]
            findings.append({
                "severity": "HIGH", "rule": "new_account_after_compromise", "ip": c["ip"], "user": e["user"],
                "failures": "", "first_seen": fmt(c["_login_ts"]), "last_seen": fmt(e["ts"]),
                "details": f"account '{e['user']}' created within {persistence_minutes} min of suspected "
                           f"compromise from {c['ip']} - possible persistence",
            })
        else:
            findings.append({
                "severity": "INFO", "rule": "new_account", "ip": "", "user": e["user"], "failures": "",
                "first_seen": fmt(e["ts"]), "last_seen": fmt(e["ts"]),
                "details": f"account '{e['user']}' created - verify it was authorised",
            })
    return findings


def main():
    p = argparse.ArgumentParser(description="Detect brute-force and compromise patterns in SSH auth logs.")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failures needed for brute-force flag (default 5)")
    p.add_argument("--window", type=int, default=5, help="brute-force window in minutes (default 5)")
    p.add_argument("--min-failures", type=int, default=2, help="failures before a success to flag compromise (default 2)")
    p.add_argument("--compromise-window", type=int, default=10, help="minutes to look back for failures (default 10)")
    p.add_argument("--persistence-window", type=int, default=30, help="minutes after a compromise to watch for new accounts (default 30)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log (default: this year)")
    p.add_argument("--out", default="report.csv", help="CSV report path")
    args = p.parse_args()

    events = parse_log(args.logfile, args.year)
    n_fail = sum(e["type"] == "failed" for e in events)
    n_ok = sum(e["type"] == "accepted" for e in events)
    print(f"Parsed {n_fail} failed logins, {n_ok} accepted logins.")

    compromises = rule_compromise(events, args.min_failures, args.compromise_window)
    findings = (rule_bruteforce(events, args.threshold, args.window)
                + compromises
                + rule_new_accounts(events, compromises, args.persistence_window))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["first_seen"]))

    if not findings:
        print("No suspicious activity detected.")
        return

    print(f"\n{len(findings)} finding(s):\n")
    for f in findings:
        target = f["ip"] or f["user"]
        print(f"[{f['severity']:<6}] {f['rule']:<30} {target:<16} {f['details']}")

    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(findings)
    print(f"\nReport written to {args.out}")


if __name__ == "__main__":
    main()
