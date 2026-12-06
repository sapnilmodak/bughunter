#!/bin/sh
# Runs INSIDE the systemd host container (see run_systemd_e2e.ps1). Phases: install | rotate <token> | inspect | finish
set -u
phase="${1:-}"
case "$phase" in
install)
  rm -rf /work && cp -R /agent /work && cd /work/packaging || exit 1
  sh ./install.sh --control-plane https://p5-cp:8444 --ca /out/server_ca.pem --release-key /out/release_key.pem ||{ echo "INSTALL FAILED"; exit 1; }
  sed -i 's/}$/, "heartbeat_seconds": 15, "sync_seconds": 15}/' /etc/anaveshak/agent.json
  cat > /tmp/enroll.json <<EOF
{"control_plane_url": "https://p5-cp:8443", "state_dir": "/var/lib/anaveshak", "server_ca_file": "/etc/anaveshak/server_ca.pem", "heartbeat_seconds": 15, "sync_seconds": 15}
EOF
  chmod 644 /tmp/enroll.json
  runuser -u anaveshak -- env PYTHONPATH=/opt/anaveshak python3 -m anaveshak_agent --config /tmp/enroll.json enroll --token "$(cat /out/token.txt)" || { echo "ENROLL FAILED"; exit 1; }
  systemctl daemon-reload
  systemctl enable --now anaveshak-agent
  sleep 6
  echo "is-active: $(systemctl is-active anaveshak-agent)"
  systemctl status anaveshak-agent --no-pager 2>&1 | head -12
  ;;
rotate)
  runuser -u anaveshak -- env PYTHONPATH=/opt/anaveshak python3 -m anaveshak_agent --config /tmp/enroll.json rotate --token "$2"
  ;;
inspect)
  systemctl show anaveshak-agent -p ActiveState,SubState,User,NRestarts,Result | cat
  PID=$(systemctl show -p MainPID --value anaveshak-agent)
  echo "main pid $PID: $(ps -o user=,rss=,nlwp=,comm= -p "$PID")"
  grep -E 'CapEff|CapBnd|NoNewPrivs' /proc/"$PID"/status
  echo "--- systemd-analyze security (exposure of the unit as written)"
  systemd-analyze security anaveshak-agent --no-pager 2>&1 | tail -4
  echo "--- journal"
  journalctl -u anaveshak-agent --no-pager 2>&1 | tail -12
  ;;
finish)
  systemctl stop anaveshak-agent
  echo "stop result: $(systemctl show -p Result,ExecMainStatus anaveshak-agent | tr '\n' ' ')"
  echo "last audit lines:"; tail -n 2 /var/lib/anaveshak/audit.log
  sh /work/packaging/uninstall.sh > /tmp/un.txt 2>&1; echo "uninstall exit: $?"
  if [ ! -e /opt/anaveshak ] && [ ! -e /var/lib/anaveshak ] && ! id anaveshak >/dev/null 2>&1 && ! systemctl list-unit-files 2>/dev/null | grep -q anaveshak-agent; then echo "UNINSTALL CLEAN"; else echo "UNINSTALL LEFT FILES"; fi
  ;;
*) echo "unknown phase"; exit 2;;
esac
