#!/usr/bin/env python3
"""
attack_sim.py - simulate an SSH brute-force attack against YOUR OWN lab VM.

Run this from your host machine (e.g. your Mac) while Sentinel runs in live
mode on the VM. It makes a burst of failed password logins so you can watch
Sentinel catch it.

Safety: only private/lab IP ranges are allowed (192.168.x.x, 10.x.x.x,
172.16-31.x.x, localhost). Only point this at machines you own.

    pip install paramiko
    python3 attack_sim.py 192.168.64.5                       # 8 failed logins
    python3 attack_sim.py 192.168.64.5 --success-user aricc   # ...then log in for real -> HIGH alert
"""

import argparse
import getpass
import ipaddress
import socket
import sys
import time

try:
    import paramiko
except ImportError:
    sys.exit("paramiko is missing - run:  pip install paramiko")

USERNAMES = ["root", "admin", "test", "ubuntu", "oracle", "pi", "guest", "user", "postgres", "ftp"]


def attempt(host, port, user, password):
    """Try one password login. Returns True if it worked."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password, timeout=5,
                       allow_agent=False, look_for_keys=False)   # force password auth
        return True
    except paramiko.AuthenticationException:
        return False
    finally:
        client.close()


def main():
    p = argparse.ArgumentParser(description="Simulate SSH brute force against your own lab VM.")
    p.add_argument("host", help="IP of your lab VM")
    p.add_argument("-p", "--port", type=int, default=22)
    p.add_argument("-n", "--count", type=int, default=8, help="number of failed attempts (default: 8)")
    p.add_argument("-d", "--delay", type=float, default=1.0, help="seconds between attempts (default: 1)")
    p.add_argument("--success-user", metavar="USER",
                   help="after the failures, log in for real as USER (prompts for the password)")
    args = p.parse_args()

    try:
        ip = ipaddress.ip_address(socket.gethostbyname(args.host))
    except (socket.gaierror, ValueError):
        sys.exit(f"Can't resolve {args.host}")
    if not (ip.is_private or ip.is_loopback):
        sys.exit(f"Refusing: {ip} is not a private/lab address. Only attack machines you own.")

    real_pw = getpass.getpass(f"Real password for {args.success_user}: ") if args.success_user else None

    print(f"Simulating {args.count} failed logins against {ip}:{args.port} ...")
    for i in range(args.count):
        user = USERNAMES[i % len(USERNAMES)]
        try:
            ok = attempt(str(ip), args.port, user, f"wrong-password-{i}")
            print(f"  [{i + 1}/{args.count}] {user:<9} -> {'SUCCESS?!' if ok else 'failed'}")
        except (OSError, paramiko.SSHException) as err:
            sys.exit(f"Connection problem: {err}  (is the VM on and is SSH running?)")
        time.sleep(args.delay)

    if args.success_user:
        ok = attempt(str(ip), args.port, args.success_user, real_pw)
        print(f"  Real login as {args.success_user} -> {'SUCCESS' if ok else 'failed (wrong password?)'}")

    print("Done. Check the Sentinel window on the VM.")


if __name__ == "__main__":
    main()
