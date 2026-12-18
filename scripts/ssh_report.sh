#!/usr/bin/env bash
#
# ssh_report.sh - quick SSH authentication report from the command line.
#
# Bash + awk triage tool for an Ubuntu server: summarises who tried to log in,
# from where, and flags IPs with suspicious numbers of failed logins.
# (sentinel.py does the time-window detection; this is the fast overview.)
#
# Usage:
#   sudo ./ssh_report.sh                        # /var/log/auth.log (falls back to journald)
#   ./ssh_report.sh -f samples/auth_attack.log  # a specific file (.gz works too)
#   sudo ./ssh_report.sh -j                     # read from journalctl instead
#   sudo ./ssh_report.sh -t 10 -n 5             # flag at 10+ failures, show top 5
#   sudo ./ssh_report.sh -q                     # quiet: print only if something is flagged (for cron)
#
# Exit codes: 0 = nothing flagged, 1 = suspicious IPs flagged, 2 = usage/input error

set -euo pipefail

LOG_FILE="/var/log/auth.log"
USE_JOURNAL=0
THRESHOLD=5
TOP=10
QUIET=0

usage() {
    sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

while getopts ":f:jt:n:qh" opt; do
    case "$opt" in
        f) LOG_FILE="$OPTARG" ;;
        j) USE_JOURNAL=1 ;;
        t) THRESHOLD="$OPTARG" ;;
        n) TOP="$OPTARG" ;;
        q) QUIET=1 ;;
        h) usage ;;
        :) echo "Option -$OPTARG needs a value" >&2; usage ;;
        *) echo "Unknown option -$OPTARG" >&2; usage ;;
    esac
done

[[ "$THRESHOLD" =~ ^[0-9]+$ && "$TOP" =~ ^[0-9]+$ ]] || { echo "-t and -n must be numbers" >&2; exit 2; }

# Colours only when writing to a terminal
if [[ -t 1 ]]; then
    RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; BLD=$'\e[1m'; RST=$'\e[0m'
else
    RED=""; YEL=""; GRN=""; BLD=""; RST=""
fi

# --- 1. Get the raw log lines -------------------------------------------------

read_input() {
    if (( USE_JOURNAL )); then
        # Ubuntu names the unit "ssh", most other distros "sshd"
        journalctl -u ssh -u sshd --no-pager -o short-iso 2>/dev/null
    elif [[ -r "$LOG_FILE" ]]; then
        if [[ "$LOG_FILE" == *.gz ]]; then zcat -- "$LOG_FILE"; else cat -- "$LOG_FILE"; fi
    elif [[ -e "$LOG_FILE" ]]; then
        echo "Cannot read $LOG_FILE (permission denied) - try sudo" >&2; exit 2
    elif command -v journalctl >/dev/null; then
        echo "${YEL}$LOG_FILE not found, using journald instead${RST}" >&2
        journalctl -u ssh -u sshd --no-pager -o short-iso 2>/dev/null
    else
        echo "Log file not found: $LOG_FILE" >&2; exit 2
    fi
}

# --- 2. Turn sshd lines into simple events ------------------------------------
# Output (tab-separated):  TYPE  USER  IP
#   FAIL    - failed password/publickey/keyboard-interactive
#   OK      - accepted login (USER, IP, METHOD in 4th column)
#   INVALID - "Invalid user X from IP" probe (no password tried, e.g. key-only servers)

extract_events() {
    awk '
    # only sshd lines (OpenSSH 9.8+ logs as "sshd-session")
    !/sshd(-session)?\[[0-9]+\]:/ { next }

    # handle rsyslog compression: "message repeated 3 times: [ Failed password ... ]"
    {
        repeat = 1
        if (match($0, /message repeated [0-9]+ times: \[ /)) {
            n = substr($0, RSTART + 17); sub(/ .*/, "", n); repeat = n + 0
        }
    }

    # find the field after "from" = IP; the field before it = username
    function from_idx(   i) { for (i = 1; i < NF; i++) if ($i == "from") return i; return 0 }

    / Failed (password|publickey|keyboard-interactive\/pam) for / {
        i = from_idx(); if (!i) next
        for (r = 0; r < repeat; r++) print "FAIL\t" $(i-1) "\t" $(i+1)
        next
    }
    / Accepted [^ ]+ for / {
        i = from_idx(); if (!i) next
        for (k = 1; k < NF; k++) if ($k == "Accepted") method = $(k+1)
        print "OK\t" $(i-1) "\t" $(i+1) "\t" method
        next
    }
    / Invalid user / {
        i = from_idx(); if (!i) next
        user = (i > 1 && $(i-1) != "user") ? $(i-1) : "(empty)"
        print "INVALID\t" user "\t" $(i+1)
        next
    }'
}

EVENTS="$(read_input | extract_events)"

count() { grep -c "^$1"$'\t' <<<"$EVENTS" || true; }
FAILS=$(count FAIL)
OKS=$(count OK)
PROBES=$(count INVALID)

# Per-IP failure counts, highest first:  "COUNT IP"
FAIL_BY_IP="$(awk -F'\t' '$1=="FAIL"{c[$3]++} END{for (ip in c) print c[ip], ip}' <<<"$EVENTS" | sort -k1,1nr -k2,2)"
FLAGGED="$(awk -v t="$THRESHOLD" '$1 >= t {print $2}' <<<"$FAIL_BY_IP")"
# IPs that failed AND later/also logged in successfully - most serious case
FAIL_THEN_OK="$(awk -F'\t' '$1=="FAIL"{f[$3]++} $1=="OK"{ok[$3]=ok[$3] (ok[$3]?",":"") $2}
                END{for (ip in ok) if (f[ip]) print ip "\t" f[ip] "\t" ok[ip]}' <<<"$EVENTS" | sort)"

FLAG_COUNT=$(grep -c . <<<"$FLAGGED" || true)

if (( QUIET )) && (( FLAG_COUNT == 0 )); then
    exit 0
fi

# --- 3. Report ----------------------------------------------------------------

line() { printf '%s\n' "------------------------------------------------------------"; }

echo "${BLD}SSH authentication report${RST}  ($(date '+%Y-%m-%d %H:%M:%S'), host: $(hostname))"
if (( USE_JOURNAL )); then echo "Source: journald"; else echo "Source: $LOG_FILE"; fi
line
printf '%-28s %s\n' "Failed logins:"         "$FAILS"
printf '%-28s %s\n' "Successful logins:"     "$OKS"
printf '%-28s %s\n' "Invalid-user probes:"   "$PROBES"
printf '%-28s %s\n' "Unique IPs with failures:" "$(grep -c . <<<"$FAIL_BY_IP" || true)"
printf '%-28s %s\n' "Flag threshold:"        ">= $THRESHOLD failures per IP"

echo
echo "${BLD}Top $TOP IPs by failed logins${RST}"
line
if [[ -z "$FAIL_BY_IP" ]]; then
    echo "  none"
else
    head -n "$TOP" <<<"$FAIL_BY_IP" | while read -r n ip; do
        if (( n >= THRESHOLD )); then
            printf '  %s%6d  %-40s FLAGGED%s\n' "$RED" "$n" "$ip" "$RST"
        else
            printf '  %6d  %s\n' "$n" "$ip"
        fi
    done
fi

echo
echo "${BLD}Top $TOP usernames tried${RST}"
line
# count failed passwords per user; for key-only servers (no password tried) fall back to invalid-user probes
USERS="$(awk -F'\t' '$1=="FAIL"{f[$2]++} $1=="INVALID"{p[$2]++}
         END{for (u in f) print f[u], u; for (u in p) if (!(u in f)) print p[u], u}' <<<"$EVENTS" | sort -k1,1nr -k2,2 | head -n "$TOP")"
if [[ -z "$USERS" ]]; then echo "  none"; else while read -r n u; do printf '  %6d  %s\n' "$n" "$u"; done <<<"$USERS"; fi

echo
echo "${BLD}Successful logins${RST}"
line
OK_LIST="$(awk -F'\t' '$1=="OK"{c[$2"\t"$3"\t"$4]++} END{for (k in c) print c[k] "\t" k}' <<<"$EVENTS" | sort -k1,1nr)"
if [[ -z "$OK_LIST" ]]; then
    echo "  none"
else
    while IFS=$'\t' read -r n u ip m; do printf '  %6d  %-15s from %-20s (%s)\n' "$n" "$u" "$ip" "$m"; done <<<"$OK_LIST"
fi

echo
if [[ -n "$FAIL_THEN_OK" ]]; then
    echo "${RED}${BLD}!! Successful login from IPs that also had failed logins:${RST}"
    while IFS=$'\t' read -r ip f users; do
        echo "${RED}   $ip  ($f failed, logged in as: $users)${RST}"
    done <<<"$FAIL_THEN_OK"
    echo "   Check these: it may be a mistyped password, or a guessed one."
    echo
fi

if (( FLAG_COUNT > 0 )); then
    echo "${RED}${BLD}$FLAG_COUNT IP(s) flagged for possible brute force.${RST} Run sentinel.py for time-window analysis."
    exit 1
else
    echo "${GRN}No IP reached the threshold.${RST}"
    exit 0
fi
