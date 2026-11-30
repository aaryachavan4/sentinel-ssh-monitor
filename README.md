# Sentinel: SSH Brute-Force Detector

A small Linux security monitoring tool written in Python. It reads SSH authentication logs (`/var/log/auth.log`), finds IPs making repeated failed login attempts in a short time window, and raises alerts with log evidence.

It's built to solve one problem properly: **spotting SSH password-guessing attacks and flagging the ones that succeeded.**

## How it works

```mermaid
flowchart LR
    A[/var/log/auth.log/] --> B[Parser<br/>regex: Failed / Accepted]
    B --> C[Events<br/>time, IP, user, kind]
    C --> D[Sliding window<br/>per source IP]
    D -->|>= threshold failures<br/>within window| E[Alert]
    C -->|later successful login<br/>from same IP| F[Escalate to HIGH]
    F --> E
    E --> G[Text report / JSON]
```

1. **Parse.** Each sshd line is matched against `Failed password/publickey ...` and `Accepted ...` patterns. Both classic syslog timestamps (`Nov 30 18:01:02`) and ISO timestamps (newer Ubuntu/Debian) work.
2. **Group by IP.** Failures are sorted by time per source IP.
3. **Sliding window.** If an IP has **≥ 5 failures within 60 seconds** (both configurable), that burst becomes one alert.
4. **Escalate.** If the same IP later logs in successfully, the alert becomes **HIGH**, meaning the password may have been guessed.
5. **Report.** Each alert shows the IP, failure count, time range, usernames tried and the raw log lines as evidence.

## Usage

Needs Python 3.8+. There are no dependencies.

```bash
# scan the real system log (needs root to read it)
sudo python3 sentinel.py

# scan a specific file
python3 sentinel.py samples/auth_attack.log

# stricter rule: 3 failures in 30 seconds
python3 sentinel.py samples/auth_attack.log --threshold 3 --window 30

# machine-readable output
python3 sentinel.py samples/auth_attack.log --json
```

The exit code is `1` when alerts fire and `0` when the log is clean, so it can be dropped into cron or a script.

## Example output

```
Sentinel: scanned 24 SSH events (22 failed logins)
2 alert(s):

[HIGH] Brute-force suspected from 198.51.100.7
  Failed logins : 6 in <= 60s
  Time range    : 2026-11-30 09:30:00 -> 2026-11-30 09:30:20
  Users tried   : aricc
  !! Successful login from this IP after the failures !!
  Evidence:
    Nov 30 09:30:00 labvm sshd[2200]: Failed password for aricc from 198.51.100.7 port 42000 ssh2
    ...

[MEDIUM] Brute-force suspected from 203.0.113.45
  Failed logins : 12 in <= 60s
  Time range    : 2026-11-30 09:10:00 -> 2026-11-30 09:10:27
  Users tried   : admin, guest, oracle, pi, root, test, ubuntu, user
  ...
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

13 unit tests cover parsing (failed, invalid-user, accepted and ISO lines, plus ignoring unrelated lines), the threshold and window edges, per-IP separation, HIGH escalation, one alert per burst, and both sample logs.

| Scenario | Sample | Expected | Result |
|---|---|---|---|
| Normal use: key logins, one user mistypes password twice | `auth_normal.log` | No alerts | ✅ No alerts (no false positive) |
| Fast attacker: 12 failures in 27s, rotating usernames | `auth_attack.log` | MEDIUM alert | ✅ Detected |
| Attacker guesses password after 6 failures | `auth_attack.log` | HIGH alert | ✅ Detected and escalated |
| Slow attacker: 4 failures, 5 min apart | `auth_attack.log` | Missed (below threshold) | ⚠️ Not detected (known limitation) |

Sample logs use documentation-reserved IP ranges (RFC 5737), not real addresses.

## Limitations

- **Slow / low-and-slow attacks** that stay under the threshold aren't caught (see the test table).
- **Distributed attacks** from many IPs, each failing only a few times, aren't correlated.
- **Batch mode only.** It scans a file once instead of tailing it live.
- Syslog timestamps have no year, so a log that crosses New Year needs `--year` handled manually.
- It only detects. It doesn't block IPs (that's what tools like fail2ban do).

## Roadmap

- [ ] Live mode (`--follow`) that tails the log in real time
- [ ] Per-username rule to catch distributed attacks on one account
- [ ] Longer second window for slow attacks
- [ ] Read from `journalctl` on systemd-only systems
- [ ] Optional blocking via `ufw` / `iptables`

## Project structure

```
sentinel.py              # parser, detection rule, CLI
samples/auth_normal.log  # benign activity
samples/auth_attack.log  # three attack scenarios
tests/test_sentinel.py   # unit tests
```
