#!/usr/bin/env bash
#
# server_check.sh - health, SSH hardening and connectivity check for an Ubuntu server.
#
# Run it on the server after setup, after config changes, or when something
# "isn't connecting". Each check prints PASS / WARN / FAIL with a hint.
#
# Usage:
#   sudo ./server_check.sh            # full check (sudo needed for sshd -T, ufw, logs)
#   ./server_check.sh --no-network    # skip internet/DNS checks (offline lab)
#
# Exit code = number of FAILs (0 means healthy).

set -uo pipefail     # no -e: a failing check must not stop the script

CHECK_NETWORK=1
[[ "${1:-}" == "--no-network" ]] && CHECK_NETWORK=0
[[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && { sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

if [[ -t 1 ]]; then
    RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; BLD=$'\e[1m'; RST=$'\e[0m'
else
    RED=""; YEL=""; GRN=""; BLD=""; RST=""
fi

PASSES=0; WARNS=0; FAILS=0
pass() { printf '  %s[PASS]%s %s\n' "$GRN" "$RST" "$1"; PASSES=$((PASSES + 1)); }
warn() { printf '  %s[WARN]%s %s\n' "$YEL" "$RST" "$1"; [[ -n "${2:-}" ]] && printf '         -> %s\n' "$2"; WARNS=$((WARNS + 1)); }
fail() { printf '  %s[FAIL]%s %s\n' "$RED" "$RST" "$1"; [[ -n "${2:-}" ]] && printf '         -> %s\n' "$2"; FAILS=$((FAILS + 1)); }
info() { printf '  %s\n' "$1"; }
section() { printf '\n%s== %s ==%s\n' "$BLD" "$1" "$RST"; }
have() { command -v "$1" >/dev/null 2>&1; }

IS_ROOT=0; [[ $EUID -eq 0 ]] && IS_ROOT=1

# --- System -------------------------------------------------------------------
section "System"
info "Host:    $(hostname)"
info "OS:      $( . /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || uname -s)"
info "Kernel:  $(uname -r)"
info "Uptime:  $(uptime -p 2>/dev/null || uptime)"
(( IS_ROOT )) || warn "Not running as root - some checks are skipped" "run with sudo for the full report"

# --- Services -----------------------------------------------------------------
section "Services"
if have systemctl && [[ -d /run/systemd/system ]]; then
    SSH_UNIT=""
    for u in ssh sshd; do
        systemctl list-unit-files "$u.service" 2>/dev/null | grep -q "^$u.service" && { SSH_UNIT=$u; break; }
    done
    if [[ -z "$SSH_UNIT" ]]; then
        fail "OpenSSH server not installed" "sudo apt install openssh-server"
    else
        # Ubuntu 22.10+ can start sshd via ssh.socket instead of ssh.service
        if systemctl is-active --quiet "$SSH_UNIT" || systemctl is-active --quiet ssh.socket 2>/dev/null; then
            pass "SSH service ($SSH_UNIT) is running"
        else
            fail "SSH service ($SSH_UNIT) is not running" "sudo systemctl enable --now $SSH_UNIT"
        fi
        if [[ "$(systemctl is-enabled "$SSH_UNIT" 2>/dev/null)" == enabled || "$(systemctl is-enabled ssh.socket 2>/dev/null)" == enabled ]]; then
            pass "SSH starts on boot"
        else
            warn "SSH is not enabled on boot" "sudo systemctl enable $SSH_UNIT"
        fi
    fi

    FAILED_UNITS=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}')
    if [[ -z "$FAILED_UNITS" ]]; then
        pass "No failed systemd units"
    else
        fail "Failed systemd units: $(echo "$FAILED_UNITS" | tr '\n' ' ')" "inspect with: systemctl status <unit>; journalctl -u <unit> -n 50"
    fi

    if systemctl is-active --quiet sentinel 2>/dev/null; then
        pass "Sentinel live monitor is running"
    else
        warn "Sentinel live monitor is not running" "sudo deploy/install.sh, or: sudo systemctl start sentinel"
    fi
else
    warn "systemd is not running here (container?) - skipping service checks"
fi

# --- SSH configuration ----------------------------------------------------------
section "SSH configuration"
if (( IS_ROOT )) && have sshd; then
    # sshd -T prints the *effective* config (main file + sshd_config.d/ includes)
    CFG="$(sshd -T 2>/dev/null)"
    get() { awk -v k="$1" '$1==k{print $2; exit}' <<<"$CFG"; }

    if sshd -t 2>/dev/null; then pass "sshd_config syntax is valid"; else fail "sshd_config has errors" "run: sudo sshd -t"; fi

    case "$(get permitrootlogin)" in
        no)                pass "Root login disabled" ;;
        prohibit-password|without-password) warn "Root can log in with a key" "set PermitRootLogin no" ;;
        *)                 fail "Root can log in with a password" "set PermitRootLogin no" ;;
    esac

    if [[ "$(get passwordauthentication)" == "no" ]]; then
        pass "Password authentication disabled (keys only)"
    else
        warn "Password authentication is enabled" "fine for the brute-force lab; use keys only on a real server"
    fi

    TRIES=$(get maxauthtries)
    if [[ -n "$TRIES" && "$TRIES" -le 4 ]]; then pass "MaxAuthTries is $TRIES"; else warn "MaxAuthTries is ${TRIES:-unknown}" "set MaxAuthTries 3"; fi

    [[ "$(get permitemptypasswords)" == "no" ]] && pass "Empty passwords not allowed" || fail "Empty passwords allowed" "set PermitEmptyPasswords no"

    SSH_PORTS=$(awk '$1=="port"{print $2}' <<<"$CFG" | tr '\n' ' ')
    info "SSH port(s): ${SSH_PORTS:-22}"
else
    warn "Skipped (needs root and sshd)"
    SSH_PORTS="22"
fi

# --- Firewall -----------------------------------------------------------------
section "Firewall"
if (( IS_ROOT )) && have ufw; then
    UFW="$(ufw status 2>/dev/null)"
    if grep -q "Status: active" <<<"$UFW"; then
        pass "ufw is active"
        for p in ${SSH_PORTS:-22}; do
            if grep -Eq "^($p(/tcp)?|OpenSSH)[[:space:]]+(ALLOW|LIMIT)" <<<"$UFW"; then
                pass "Firewall allows SSH on port $p"
            else
                fail "Firewall is active but SSH port $p is not allowed" "sudo ufw allow $p/tcp  (or: sudo ufw limit OpenSSH)"
            fi
        done
    else
        warn "ufw is inactive" "sudo ufw allow OpenSSH && sudo ufw enable"
    fi
else
    warn "Skipped (needs root and ufw)"
fi

# --- Network ------------------------------------------------------------------
section "Network"
if have ip; then
    IPS=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2": "$4}' | tr '\n' ' ')
    [[ -n "$IPS" ]] && pass "IPv4 address(es): $IPS" || fail "No global IPv4 address" "check: ip addr; sudo netplan apply"

    GW=$(ip route show default 2>/dev/null | awk '{print $3; exit}')
    if [[ -z "$GW" ]]; then
        fail "No default gateway" "check: ip route; VM network adapter settings"
    elif ping -c 2 -W 2 "$GW" >/dev/null 2>&1; then
        pass "Gateway $GW reachable"
    else
        warn "Gateway $GW does not answer ping" "some gateways block ping; check: ip neigh"
    fi
fi

if (( CHECK_NETWORK )); then
    if ping -c 2 -W 2 1.1.1.1 >/dev/null 2>&1; then
        pass "Internet reachable (1.1.1.1)"
    else
        fail "No internet connectivity" "check gateway/NAT; then: traceroute 1.1.1.1"
    fi
    if getent hosts ubuntu.com >/dev/null 2>&1; then
        pass "DNS resolution works"
    else
        fail "DNS resolution fails" "check: resolvectl status; cat /etc/resolv.conf"
    fi
fi

if have ss; then
    info "Listening TCP ports:"
    ss -tln 2>/dev/null | awk 'NR>1{print "    " $4}' | sort -u
    if ss -tln 2>/dev/null | awk 'NR>1{print $4}' | grep -Eq ":(${SSH_PORTS// /|})\$"; then
        pass "sshd is listening"
    else
        fail "Nothing listening on SSH port(s) ${SSH_PORTS}" "sudo systemctl restart ssh; sudo journalctl -u ssh -n 30"
    fi
fi

# --- Resources ----------------------------------------------------------------
section "Resources"
DISK=$(df -P / | awk 'NR==2{gsub("%","",$5); print $5}')
if   (( DISK >= 90 )); then fail "Root disk ${DISK}% full" "find big files: sudo du -xh / | sort -h | tail"
elif (( DISK >= 80 )); then warn "Root disk ${DISK}% full"
else pass "Root disk ${DISK}% used"; fi

if [[ -r /proc/meminfo ]]; then
    MEM=$(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{printf "%d", (t-a)*100/t}' /proc/meminfo)
    (( MEM >= 90 )) && warn "Memory ${MEM}% used" || pass "Memory ${MEM}% used"
fi

# --- Authentication activity ----------------------------------------------------
section "Authentication activity"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if (( IS_ROOT )) && [[ -x "$SCRIPT_DIR/ssh_report.sh" ]]; then
    if "$SCRIPT_DIR/ssh_report.sh" -q >/dev/null 2>&1; then
        pass "No IPs over the brute-force threshold"
    else
        warn "Suspicious SSH activity found" "run: sudo $SCRIPT_DIR/ssh_report.sh"
    fi
else
    warn "Skipped (needs root and scripts/ssh_report.sh)"
fi

# --- Summary --------------------------------------------------------------------
printf '\n%sSummary:%s %s%d passed%s, %s%d warnings%s, %s%d failed%s\n' \
    "$BLD" "$RST" "$GRN" "$PASSES" "$RST" "$YEL" "$WARNS" "$RST" "$RED" "$FAILS" "$RST"
exit "$FAILS"
