#!/usr/bin/env bash
#
# test_scripts.sh - tests for the Bash tools. Run: bash tests/test_scripts.sh

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { echo "  ok    $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

REPORT=scripts/ssh_report.sh
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

echo "Syntax"
for f in scripts/*.sh deploy/install.sh; do
    check "bash -n $f" "bash -n '$f'"
done

echo "ssh_report.sh on samples/auth_attack.log"
OUT=$("$REPORT" -f samples/auth_attack.log); RC=$?
check "exit code 1 when IPs are flagged"          "[[ $RC -eq 1 ]]"
check "counts 22 failed logins"                   "grep -Eq 'Failed logins: +22$' <<<\"\$OUT\""
check "counts 2 successful logins"                "grep -Eq 'Successful logins: +2$' <<<\"\$OUT\""
check "flags fast attacker 203.0.113.45 (12)"     "grep -Eq '12 +203\.0\.113\.45 .*FLAGGED' <<<\"\$OUT\""
check "flags 198.51.100.7 (6)"                    "grep -Eq '6 +198\.51\.100\.7 .*FLAGGED' <<<\"\$OUT\""
check "does not flag slow attacker (4 < 5)"       "! grep -Eq '192\.0\.2\.99 .*FLAGGED' <<<\"\$OUT\""
check "warns about login after failures"          "grep -q '198.51.100.7  (6 failed, logged in as: aricc)' <<<\"\$OUT\""
check "invalid users counted as usernames"        "grep -Eq '[0-9]+ +admin$' <<<\"\$OUT\""

echo "ssh_report.sh on samples/auth_normal.log"
OUT=$("$REPORT" -f samples/auth_normal.log); RC=$?
check "exit code 0 on normal activity"            "[[ $RC -eq 0 ]]"
check "quiet mode prints nothing when clean"      "[[ -z \$('$REPORT' -q -f samples/auth_normal.log) ]]"
check "lower threshold (-t 2) flags the typo IP"  "! '$REPORT' -q -t 2 -f samples/auth_normal.log >/dev/null"

echo "Log format edge cases"
cat > "$TMP/edge.log" <<'EOF'
2026-12-18T10:00:01.123456+01:00 vm sshd-session[42]: Failed password for root from 10.9.9.9 port 22 ssh2
Dec 18 10:00:05 vm sshd[43]: message repeated 4 times: [ Failed password for root from 10.9.9.9 port 22 ssh2]
Dec 18 10:00:09 vm sshd[44]: Invalid user  from 10.8.8.8 port 50000
Dec 18 10:00:10 vm sshd[45]: Failed password for invalid user oracle from 2001:db8::1 port 22 ssh2
Dec 18 10:00:11 vm CRON[46]: pam_unix(cron:session): session opened for user root
EOF
OUT=$("$REPORT" -f "$TMP/edge.log")
check "ISO timestamp + sshd-session parsed, 'message repeated' expanded (1+4=5)" "grep -Eq '5 +10\.9\.9\.9 .*FLAGGED' <<<\"\$OUT\""
check "IPv6 address parsed"                       "grep -Eq '1 +2001:db8::1' <<<\"\$OUT\""
check "empty username shown as (empty)"           "grep -q '(empty)' <<<\"\$OUT\""
check "non-sshd lines ignored (6 fails total)"    "grep -Eq 'Failed logins: +6$' <<<\"\$OUT\""

gzip -c samples/auth_attack.log > "$TMP/auth.log.1.gz"
OUT=$("$REPORT" -f "$TMP/auth.log.1.gz")
check "reads rotated .gz logs"                    "grep -Eq 'Failed logins: +22$' <<<\"\$OUT\""

echo "Errors"
check "rejects non-numeric threshold"             "! '$REPORT' -t abc -f samples/auth_normal.log >/dev/null 2>&1"

echo
echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
