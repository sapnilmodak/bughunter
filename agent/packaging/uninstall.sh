#!/bin/sh
# Complete, explicit removal of the ANAVESHAK agent (Linux). Prints what it removes. Does NOT contact the control plane:
# ask an administrator to REVOKE the agent in the console as well, so its certificate stops being accepted immediately.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
KEEP_STATE=0
[ "${1:-}" = "--keep-state" ] && KEEP_STATE=1

if command -v systemctl >/dev/null 2>&1; then
  echo "stopping and disabling the service"
  systemctl disable --now anaveshak-agent 2>/dev/null || true
fi
echo "removing /etc/systemd/system/anaveshak-agent.service"; rm -f /etc/systemd/system/anaveshak-agent.service
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload || true
echo "removing /usr/local/bin/anaveshak-agent"; rm -f /usr/local/bin/anaveshak-agent
echo "removing /opt/anaveshak";  rm -rf /opt/anaveshak
echo "removing /etc/anaveshak";  rm -rf /etc/anaveshak
if [ "$KEEP_STATE" -eq 0 ]; then
  echo "removing /var/lib/anaveshak (private key, certificate, audit log)"; rm -rf /var/lib/anaveshak
  id anaveshak >/dev/null 2>&1 && userdel anaveshak 2>/dev/null || true
else
  echo "keeping /var/lib/anaveshak and the 'anaveshak' user (--keep-state)"
fi
echo "Done. The agent left nothing behind it did not create. Remember to revoke this agent in the control plane."
