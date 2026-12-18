#!/usr/bin/env bash
#
# install.sh - deploy Sentinel on an Ubuntu server.
#
#   * copies the project to /opt/sentinel
#   * installs and starts the "sentinel" systemd service (live monitoring)
#   * adds a daily cron job that writes an SSH report when something is flagged
#
# Usage (on the server, from the project folder):
#   sudo deploy/install.sh            # install / update
#   sudo deploy/install.sh --remove   # uninstall

set -euo pipefail

INSTALL_DIR=/opt/sentinel
LOG_DIR=/var/log/sentinel
UNIT=/etc/systemd/system/sentinel.service
CRON=/etc/cron.d/sentinel-report
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }

if [[ "${1:-}" == "--remove" ]]; then
    systemctl disable --now sentinel 2>/dev/null || true
    rm -f "$UNIT" "$CRON"
    rm -rf "$INSTALL_DIR"
    systemctl daemon-reload
    echo "Sentinel removed (alerts kept in $LOG_DIR)."
    exit 0
fi

command -v python3 >/dev/null || { echo "python3 is missing: sudo apt install -y python3" >&2; exit 1; }

echo "[1/4] Copying files to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR/scripts" "$LOG_DIR"
install -m 0755 "$SRC_DIR/sentinel.py" "$INSTALL_DIR/sentinel.py"
install -m 0755 "$SRC_DIR"/scripts/*.sh "$INSTALL_DIR/scripts/"
chmod 0750 "$LOG_DIR"

echo "[2/4] Choosing log source"
if [[ -f /var/log/auth.log ]]; then
    SOURCE=""
    echo "      using /var/log/auth.log"
else
    SOURCE="--journal"
    echo "      /var/log/auth.log not found, using journald"
fi

echo "[3/4] Installing systemd service"
sed "s|@SOURCE@|$SOURCE|" "$SRC_DIR/deploy/sentinel.service" > "$UNIT"
systemctl daemon-reload
systemctl enable --now sentinel
systemctl restart sentinel   # pick up new code on re-install

echo "[4/4] Installing daily report (cron, 07:00)"
cat > "$CRON" <<EOF
# Sentinel: daily SSH report, written only when an IP is flagged
0 7 * * * root $INSTALL_DIR/scripts/ssh_report.sh -q >> $LOG_DIR/daily_report.log 2>&1
EOF
chmod 0644 "$CRON"

echo
systemctl --no-pager --lines=0 status sentinel || true
echo
echo "Done."
echo "  Live alerts:   sudo tail -f $LOG_DIR/alerts.jsonl"
echo "  Service logs:  sudo journalctl -u sentinel -f"
echo "  Health check:  sudo $INSTALL_DIR/scripts/server_check.sh"
