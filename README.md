# failed-login-detector

A Python tool that reads Linux SSH authentication logs and detects brute-force attempts, likely account compromises, and suspicious new accounts, then writes a prioritised CSV incident report.

> **Note:** The log in `sample_data/` is synthetic, created for demonstration. The IP addresses in it are not evidence of real attacks.

## What it detects

| Rule | Severity | What it looks for |
|------|----------|-------------------|
| `brute_force` | MEDIUM | An IP with many failed logins inside a short time window |
| `failed_then_success` | HIGH | An IP that failed to log in, then **succeeded** shortly after (possible compromise) |
| `new_account_after_compromise` | HIGH | A user account created soon after a suspected compromise (possible persistence) |
| `new_account` | INFO | Any other account creation, flagged for manual review |

Counting failed logins alone misses the most important event: the one time the attacker gets in. The second and third rules cover that.

## Quick start

Requires Python 3.8+ and no third-party packages.

```bash
git clone https://github.com/Khairiya/failed-login-detector.git
cd failed-login-detector
python detector.py sample_data/auth.log --year 2026
```

If `python` isn't recognised, use `python3`.

## Example output

```
Parsed 4 failed logins, 2 accepted logins.

2 finding(s):

[HIGH  ] failed_then_success            45.33.32.156     2 failures then successful password login as 'root' - possible compromise
[HIGH  ] new_account_after_compromise   45.33.32.156     account 'backup_svc' created within 30 min of suspected compromise from 45.33.32.156 - possible persistence

Report written to report.csv
```

Lowering the brute-force threshold (`--threshold 2`) also reports the repeated failures from `185.220.101.44` as MEDIUM findings. A CSV report is written with the columns `severity, rule, ip, user, failures, first_seen, last_seen, details`.

## Options

| Option | Default | Meaning |
|--------|---------|---------|
| `--threshold` | 5 | Failures needed to flag brute force |
| `--window` | 5 | Brute-force window, in minutes |
| `--min-failures` | 2 | Failures before a success to flag a compromise |
| `--compromise-window` | 10 | Minutes to look back for failures before a success |
| `--persistence-window` | 30 | Minutes after a compromise to watch for new accounts |
| `--year` | current year | Year of the log (auth logs don't store one) |
| `--out` | `report.csv` | Path for the CSV report |

## How it works

1. **Parse:** regular expressions pull failed logins, accepted logins, and account creations out of each log line, with timestamps.
2. **Brute force:** for each IP, a sliding time window counts failures and flags the busiest window if it meets the threshold.
3. **Compromise:** for each successful login, the tool looks back a few minutes for failed attempts from the same IP.
4. **Persistence:** new accounts created shortly after a flagged login are escalated to HIGH.
5. **Report:** findings are sorted by severity and printed and saved to CSV.

## Limitations

- Only parses OpenSSH and `useradd` lines in the standard Linux `auth.log` format. Other distributions or log formats need new patterns.
- Detection is rule-based with fixed thresholds, so it will produce false positives (for example, a user mistyping a password) and can miss slow, distributed attacks from many IPs.
- Reads a log file after the fact. It does not monitor in real time or block anything.
- Compromise detection looks at IPv4 addresses only and does not use GeoIP or threat-intelligence data.

## Possible improvements

- Real-time monitoring by following a live log
- Support for other log formats and IPv6
- Charts of failed logins over time
- JSON output and a blocklist export
- Unit tests with sample logs for each rule

## What I learned

Building this taught me how SSH authentication events appear in logs, how to correlate separate events (failures, then a success, then a new account) to spot an attack chain, and why a count of failures is not enough on its own.

## License

MIT
