# Sentinel: SSH Brute-Force Detector

A small Linux security monitoring tool for Ubuntu servers, written in Python and Bash. It reads SSH authentication logs (`/var/log/auth.log`), finds IPs making repeated failed login attempts in a short time window, and raises alerts with log evidence.

It's built to solve one problem properly: **spotting SSH password-guessing attacks and flagging the ones that succeeded.** It runs in two modes: scanning a log after the fact, or **live**, watching a server and alerting within seconds of an attack.

It was tested end-to-end in a home lab: an Ubuntu VM ran SSH and Sentinel, and the host machine ran a simulated brute-force attack against it. See **[docs/LAB_SETUP.md](docs/LAB_SETUP.md)**.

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

1. **Parse.** Each sshd line is matched against `Failed password/publickey ...` and `Accepted ...` patterns. It handles classic syslog timestamps (`Nov 30 18:01:02`), ISO timestamps (newer Ubuntu/Debian and journald), and the `sshd-session` process name used by OpenSSH 9.8+.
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

# LIVE: watch the server and alert as attacks happen
sudo python3 sentinel.py --follow --alert-log alerts.jsonl

# LIVE on systems without auth.log (journald only, e.g. Debian 12)
sudo python3 sentinel.py --follow --journal
```

Live mode works like `tail -F`. It survives log rotation, alerts once per attack burst, and re-alerts if a burst escalates to HIGH.

### Simulating an attack (your own lab only)

`attack_sim.py` runs on another machine and fires a burst of failed SSH password logins at your lab VM, optionally followed by a real login:

```bash
pip3 install paramiko
python3 attack_sim.py <vm-ip> --success-user <vm-user>
```

It refuses any target outside private/lab IP ranges.

The exit code is `1` when alerts fire and `0` when the log is clean, so it can be dropped into cron or a script.

## Bash tools (server administration)

Alongside the Python detector, `scripts/` has Bash tools for running and looking after the server itself.

| Script | What it does |
|---|---|
| `scripts/ssh_report.sh` | Fast SSH triage with `awk`: failed logins per IP, top usernames tried, successful logins, and a warning when an IP that failed also logged in. Flags IPs over a threshold. Reads `auth.log`, rotated `.gz` logs or journald. |
| `scripts/server_check.sh` | Health and hardening check: SSH service status, effective `sshd` config (root login, password auth, MaxAuthTries), `ufw` rules, IP/gateway/DNS/internet connectivity, listening ports, failed systemd units, disk and memory. Prints PASS / WARN / FAIL with a fix hint for each. |
| `deploy/install.sh` | Deploys to `/opt/sentinel`, installs Sentinel as a hardened **systemd service** (live monitoring), and adds a daily cron report. `--remove` uninstalls. |

```bash
sudo scripts/ssh_report.sh                  # report from /var/log/auth.log (falls back to journald)
scripts/ssh_report.sh -f samples/auth_attack.log -t 5 -n 5
sudo scripts/ssh_report.sh -q               # prints only if an IP is flagged (cron-friendly)

sudo scripts/server_check.sh                # full health / hardening / connectivity check
sudo deploy/install.sh                      # run Sentinel as a service
sudo journalctl -u sentinel -f              # watch the service
```

`ssh_report.sh` exits `1` when it flags something; `server_check.sh` exits with the number of failed checks.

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
python3 -m unittest discover -s tests -v   # Python detector
bash tests/test_scripts.sh                  # Bash tools
```

`tests/test_scripts.sh` has 20 checks for the Bash tools: counts and flags on both sample logs, quiet mode and exit codes, ISO / `sshd-session` lines, rsyslog `message repeated N times`, IPv6, empty usernames, and rotated `.gz` logs.

14 unit tests cover parsing (failed, invalid-user, accepted, ISO and `sshd-session` lines, plus ignoring unrelated lines), the threshold and window edges, per-IP separation, HIGH escalation, one alert per burst, and both sample logs.

| Scenario | Sample | Expected | Result |
|---|---|---|---|
| Normal use: key logins, one user mistypes password twice | `auth_normal.log` | No alerts | ✅ No alerts (no false positive) |
| Fast attacker: 12 failures in 27s, rotating usernames | `auth_attack.log` | MEDIUM alert | ✅ Detected |
| Attacker guesses password after 6 failures | `auth_attack.log` | HIGH alert | ✅ Detected and escalated |
| Slow attacker: 4 failures, 5 min apart | `auth_attack.log` | Missed (below threshold) | ⚠️ Not detected (known limitation) |
| **Live:** `attack_sim.py` fires 6 failed logins at a real Ubuntu sshd, then logs in | live `--follow` | MEDIUM, then HIGH | ✅ Alerted on 5th failure, escalated to HIGH on login |

Sample logs use documentation-reserved IP ranges (RFC 5737), not real addresses.

## Limitations

- **Slow / low-and-slow attacks** that stay under the threshold aren't caught (see the test table).
- **Distributed attacks** from many IPs, each failing only a few times, aren't correlated.
- **IP-based only.** Many users behind one NAT look like a single IP, and an attacker rotating IPs looks like many small ones.
- Syslog timestamps have no year, so a log that crosses New Year needs `--year` handled manually.
- It only detects. It doesn't block IPs (that's what tools like fail2ban do).

## Roadmap

- [x] Live mode (`--follow`) that tails the log in real time
- [x] Read from `journalctl` on systemd-only systems
- [x] Tested against a real sshd in a VM lab
- [ ] Per-username rule to catch distributed attacks on one account
- [ ] Longer second window for slow attacks
- [x] Run as a systemd service (`deploy/install.sh`)
- [ ] Send alerts to email/Discord
- [ ] Optional blocking via `ufw` / `iptables`

## Project structure

```
sentinel.py              # parser, detection rule, live monitor, CLI
attack_sim.py            # lab-only brute-force simulator (run from host)
docs/LAB_SETUP.md        # VM lab setup and end-to-end test
samples/auth_normal.log  # benign activity
samples/auth_attack.log  # three attack scenarios
scripts/ssh_report.sh    # Bash: SSH login report / triage
scripts/server_check.sh  # Bash: server health, SSH hardening, connectivity checks
deploy/install.sh        # Bash: install as systemd service + daily cron report
deploy/sentinel.service  # systemd unit
tests/test_sentinel.py   # unit tests (Python)
tests/test_scripts.sh    # tests for the Bash tools
```
