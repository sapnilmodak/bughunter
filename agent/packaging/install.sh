#!/bin/sh
# Explicit, administrator-run installer for the ANAVESHAK agent (Linux). It never runs implicitly, never hides anything and prints each step.
# Usage: sudo ./install.sh --control-plane https://cp.example:8443 --ca /path/to/server_ca.pem [--package /path/to/anaveshak-agent-X.Y.Z.tar.gz --sha256 HEX] [--release-key /path/to/release_pub.pem ...]
# --release-key (repeatable) pins a release publisher's Ed25519 public key in the root-owned configuration. Updates delivered by the control plane are run ONLY if signed by such a key; without
# one the agent refuses updates and keeps running the installed version.
# After installing, enroll with the one-time token an operator issued:  sudo -u anaveshak anaveshak-agent enroll --token <token>   then   systemctl enable --now anaveshak-agent
# The installer does NOT enable or start the service and does NOT enroll: those are separate, deliberate actions.
set -eu

CP=""; CA=""; PKG=""; SHA=""; NL='
'; KEYS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --control-plane) CP="$2"; shift 2;;
    --ca) CA="$2"; shift 2;;
    --package) PKG="$2"; shift 2;;
    --sha256) SHA="$2"; shift 2;;
    --release-key) [ -f "$2" ] && grep -q 'BEGIN PUBLIC KEY' "$2" || { echo "--release-key must be a public key file (PEM): $2" >&2; exit 2; }; KEYS="$KEYS$2$NL"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root (an administrator must install the agent explicitly)" >&2; exit 1; }
case "$CP" in https://*) ;; *) echo "--control-plane must be an https:// URL" >&2; exit 2;; esac
[ -f "$CA" ] || { echo "--ca must point to the control plane CA certificate (PEM)" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 -c "import cryptography" 2>/dev/null || { echo "python3 'cryptography' package is required (>= 41)" >&2; exit 1; }

PY=/usr/bin/python3                                             # the unit uses /usr/bin/python3; the command uses the same one when it has the dependency
"$PY" -c "import cryptography" 2>/dev/null || PY="$(command -v python3)"

echo "[1/5] creating the unprivileged service user 'anaveshak' (no login shell, no home)"
id anaveshak >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin anaveshak

echo "[2/5] installing the agent package into /opt/anaveshak (root-owned, not writable by the service)"
install -d -m 0755 /opt/anaveshak
if [ -n "$PKG" ]; then
  [ -n "$SHA" ] || { echo "--sha256 is required with --package: compare it with the SIGNED release manifest" >&2; exit 2; }
  echo "$SHA  $PKG" | sha256sum -c - >/dev/null || { echo "package digest does not match --sha256; refusing to install" >&2; exit 1; }
  tar -xzf "$PKG" -C /opt/anaveshak
else
  SRC="$(cd "$(dirname "$0")/.." && pwd)/anaveshak_agent"
  [ -d "$SRC" ] || { echo "no --package given and no source tree found next to the installer" >&2; exit 1; }
  rm -rf /opt/anaveshak/anaveshak_agent && cp -R "$SRC" /opt/anaveshak/anaveshak_agent
fi
chown -R root:root /opt/anaveshak && chmod -R go-w /opt/anaveshak
# the `anaveshak-agent` command: runs the installed package only (-E ignores PYTHON* variables, the current directory is removed from the import path)
install -d -m 0755 /usr/local/bin
cat > /usr/local/bin/anaveshak-agent <<EOF
#!/bin/sh
exec "$PY" -E -B -c 'import sys; sys.path[0] = "/opt/anaveshak"; from anaveshak_agent.__main__ import main; sys.exit(main())' "\$@"
EOF
chown root:root /usr/local/bin/anaveshak-agent && chmod 0755 /usr/local/bin/anaveshak-agent

echo "[3/5] writing /etc/anaveshak/agent.json (HTTPS only) and the control plane CA"
install -d -m 0755 /etc/anaveshak
install -m 0644 "$CA" /etc/anaveshak/server_ca.pem
printf '%s' "$KEYS" | "$PY" -c '
import json, sys
cfg = {"control_plane_url": sys.argv[1], "state_dir": "/var/lib/anaveshak", "server_ca_file": "/etc/anaveshak/server_ca.pem"}
keys = [open(p, encoding="ascii").read() for p in sys.stdin.read().splitlines() if p]
if keys:
    cfg["release_keys"] = keys
print(json.dumps(cfg))
' "$CP" > /etc/anaveshak/agent.json
chown root:root /etc/anaveshak/agent.json && chmod 0644 /etc/anaveshak/agent.json

echo "[4/5] creating the private state directory"
install -d -o anaveshak -g anaveshak -m 0700 /var/lib/anaveshak

echo "[5/5] installing the systemd unit (not enabled, not started)"
if [ -d /etc/systemd/system ]; then
  install -m 0644 "$(dirname "$0")/anaveshak-agent.service" /etc/systemd/system/anaveshak-agent.service
  command -v systemctl >/dev/null && systemctl daemon-reload || true
else
  echo "systemd not found: the unit was not installed; run 'anaveshak-agent run' as the 'anaveshak' user under your own supervisor (restart on failure)"
fi
echo "Installed. Next (explicit, manual): enroll with a one-time token, then enable the service. See uninstall.sh to remove everything."
