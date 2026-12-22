#!/usr/bin/env python3
"""Failed-login detector: flags IPs with many failed SSH logins in a short window.

Usage:
    python detector.py sample_data/sample_auth.log
    python detector.py sample_data/sample_auth.log --threshold 5 --window 5
"""
import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime, timedelta

# Matches lines like:
# Jan 12 03:14:15 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52114 ssh2
FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_log(path, year):
    """Yield (timestamp, ip, username) for every failed-login line."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = FAILED_RE.match(line)
            if not m:
                continue
            # auth.log has no year, so we supply one
            ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            yield ts, m["ip"], m["user"]


def find_bruteforce(events, threshold, window_minutes):
    """Return IPs with >= threshold failures inside any sliding window."""
    by_ip = defaultdict(list)
    for ts, ip, user in events:
        by_ip[ip].append((ts, user))

    window = timedelta(minutes=window_minutes)
    flagged = []
    for ip, attempts in by_ip.items():
        attempts.sort()
        start = 0
        best = 0
        for end in range(len(attempts)):
            while attempts[end][0] - attempts[start][0] > window:
                start += 1
            best = max(best, end - start + 1)
        if best >= threshold:
            flagged.append({
                "ip": ip,
                "total_failures": len(attempts),
                "max_in_window": best,
                "first_seen": attempts[0][0].isoformat(sep=" "),
                "last_seen": attempts[-1][0].isoformat(sep=" "),
                "usernames_tried": len({u for _, u in attempts}),
            })
    return sorted(flagged, key=lambda r: r["max_in_window"], reverse=True)


def main():
    p = argparse.ArgumentParser(description="Detect brute-force login patterns.")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failures needed to flag (default 5)")
    p.add_argument("--window", type=int, default=5, help="window in minutes (default 5)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log")
    p.add_argument("--out", default="report.csv", help="CSV report path")
    args = p.parse_args()

    events = list(parse_log(args.logfile, args.year))
    flagged = find_bruteforce(events, args.threshold, args.window)

    print(f"Parsed {len(events)} failed logins.")
    if not flagged:
        print("No brute-force patterns detected.")
        return

    print(f"\nFlagged {len(flagged)} IP(s) with >= {args.threshold} failures in {args.window} min:\n")
    print(f"{'IP':<16}{'Total':>7}{'Peak/win':>10}{'Users':>7}")
    for r in flagged:
        print(f"{r['ip']:<16}{r['total_failures']:>7}{r['max_in_window']:>10}{r['usernames_tried']:>7}")

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=flagged[0].keys())
        w.writeheader()
        w.writerows(flagged)
    print(f"\nReport written to {args.out}")


if __name__ == "__main__":
    main()
