# Lab Setup: Sentinel on a Linux VM

This connects Sentinel to a real Linux machine: an Ubuntu VM is the **target** running SSH and Sentinel, and the host Mac is the **attacker** running `attack_sim.py`.

```mermaid
flowchart LR
    subgraph Host["Host (Mac) - attacker"]
        A[attack_sim.py]
    end
    subgraph VM["Ubuntu VM - target"]
        S[sshd :22] --> L[/var/log/auth.log<br/>or journal/]
        L --> M[sentinel.py --follow]
        M --> O[Live alerts + alerts.jsonl]
    end
    A -- SSH password guesses --> S
```

## 1. Prepare the VM

Any hypervisor works (VMware Fusion, UTM, Parallels, VirtualBox). On Apple Silicon Macs use the **ARM64** Ubuntu Server image. Default NAT networking is fine, because the Mac can reach the VM on its private IP.

Inside the VM:

```bash
sudo apt update
sudo apt install -y openssh-server git python3
sudo systemctl enable --now ssh
ip -4 addr show | grep inet        # note the VM's IP, e.g. 192.168.64.5
```

Check that password logins are allowed (needed for the simulated attack):

```bash
sudo sshd -T | grep passwordauthentication     # should say: passwordauthentication yes
```

If it says `no`, set `PasswordAuthentication yes` in `/etc/ssh/sshd_config` (or a file in `/etc/ssh/sshd_config.d/`) and run `sudo systemctl restart ssh`.

## 2. Install and start Sentinel on the VM

```bash
git clone https://github.com/aaryachavan4/sentinel-ssh-monitor.git
cd sentinel-ssh-monitor
ls /var/log/auth.log                    # does the system log to auth.log?

sudo python3 sentinel.py --follow --alert-log alerts.jsonl          # if auth.log exists
sudo python3 sentinel.py --follow --journal --alert-log alerts.jsonl  # if it doesn't (journald only)
```

Leave this window open. Sentinel is now watching live.

## 3. Attack from the Mac

From a terminal on the host, first confirm normal SSH works:

```bash
ssh <your-vm-user>@192.168.64.5
```

Then run the simulated brute force:

```bash
pip3 install paramiko
python3 attack_sim.py 192.168.64.5                               # 8 failed logins -> MEDIUM alert
python3 attack_sim.py 192.168.64.5 --success-user <your-vm-user>  # failures, then a real login -> HIGH alert
```

`attack_sim.py` refuses to target anything outside private/lab IP ranges.

## 4. Expected result

Within a second or two of the 5th failed attempt, the VM window shows:

```
[18:48:00] ALERT
[MEDIUM] Brute-force suspected from 192.168.64.1
  Failed logins : 5 in <= 60s
  Users tried   : admin, oracle, root, test, ubuntu
  ...
```

With `--success-user`, a second alert follows as soon as the real login lands:

```
[18:48:04] ALERT
[HIGH] Brute-force suspected from 192.168.64.1
  !! Successful login from this IP after the failures !!
```

Every alert is also appended to `alerts.jsonl` as one JSON object per line, ready for a SIEM or a script.

## 5. False-positive check

Log in normally a few times and mistype your password once or twice. Sentinel should stay silent.

## 6. Harden, check and run as a service

Lock SSH down a bit and turn on the firewall (keep `PasswordAuthentication yes` while you test the attack):

```bash
echo -e "PermitRootLogin no\nMaxAuthTries 3" | sudo tee /etc/ssh/sshd_config.d/10-hardening.conf
sudo sshd -t && sudo systemctl restart ssh
sudo ufw allow OpenSSH && sudo ufw enable
```

Run the health check, then install Sentinel as a service:

```bash
sudo scripts/server_check.sh       # fix anything marked FAIL
sudo deploy/install.sh             # systemd service + daily cron report
sudo journalctl -u sentinel -f     # re-run attack_sim.py from the Mac and watch alerts arrive
sudo scripts/ssh_report.sh         # summary of everything the attack left in the logs
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `Permission denied` reading the log | Run Sentinel with `sudo` |
| `Log file not found: /var/log/auth.log` | The system uses journald only; add `--journal` |
| Attack script: `Unable to connect to port 22` | VM is off, SSH isn't running (`sudo systemctl status ssh`), or wrong IP |
| `server_check.sh`: no gateway / no internet | Check the VM's network mode in UTM (Shared Network), then `ip route` and `ping` the gateway |
| Attack runs but no alert | Check `passwordauthentication yes`; check `sudo tail -f /var/log/auth.log` shows the failures |
