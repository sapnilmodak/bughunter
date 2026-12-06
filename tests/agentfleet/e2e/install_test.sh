#!/bin/sh
# Executes agent/packaging/install.sh and uninstall.sh as root in a clean Debian-based container (python:3.12-slim) and checks what they do and leave behind.
# Mounted by run_install_test.ps1: /agent = the repo's agent/ directory (read-only). Prints PASS/FAIL lines; exit code 1 if any FAIL.
fails=0
ok()   { echo "PASS $1"; }
bad()  { echo "FAIL $1"; fails=$((fails+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

mkdir -p /etc/systemd/system            # the slim image has no systemd: only the unit FILE placement is exercised
cp -R /agent /work && cd /work/packaging
printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' > /ca.pem

# ---- negative cases first
sh ./install.sh --control-plane http://cp.example --ca /ca.pem >/tmp/o 2>&1; check "refuses a non-https control plane URL" "[ \$? -eq 2 ]"
sh ./install.sh --control-plane https://cp.example:8443 --ca /nonexistent >/tmp/o 2>&1; check "refuses a missing CA file" "[ \$? -eq 2 ]"
sh ./install.sh --control-plane https://cp.example:8443 --ca /ca.pem >/tmp/o 2>&1; check "refuses to install when the cryptography dependency is missing" "[ \$? -eq 1 ] && grep -q cryptography /tmp/o"
check "a refused install created no user and no files" "! id anaveshak >/dev/null 2>&1 && [ ! -e /opt/anaveshak ] && [ ! -e /etc/anaveshak ]"
pip install -q --no-cache-dir 'cryptography>=41' >/dev/null 2>&1; check "dependency installed for the real run" "python3 -c 'import cryptography'"

# ---- package with a wrong checksum is refused before extraction
tar -czf /pkg.tgz -C /agent anaveshak_agent
GOOD=$(sha256sum /pkg.tgz | cut -d' ' -f1)
sh ./install.sh --control-plane https://cp.example:8443 --ca /ca.pem --package /pkg.tgz --sha256 0000000000000000000000000000000000000000000000000000000000000000 >/tmp/o 2>&1; check "refuses a package whose SHA-256 does not match" "[ \$? -eq 1 ] && [ ! -e /opt/anaveshak/anaveshak_agent ]"
sh ./install.sh --control-plane https://cp.example:8443 --ca /ca.pem --package /pkg.tgz >/tmp/o 2>&1; check "refuses --package without --sha256" "[ \$? -eq 2 ]"

# ---- the real install
sh ./install.sh --control-plane https://cp.example:8443 --ca /ca.pem --package /pkg.tgz --sha256 "$GOOD" >/tmp/o 2>&1; check "install with a verified package succeeds" "[ \$? -eq 0 ]"
check "service user exists, no login shell, no home" "id anaveshak >/dev/null && getent passwd anaveshak | grep -q nologin && [ ! -d /home/anaveshak ]"
check "code is root-owned and not writable by group/other" "[ \"\$(stat -c %U /opt/anaveshak/anaveshak_agent/policy.py)\" = root ] && [ -z \"\$(find /opt/anaveshak -perm /022 ! -type l)\" ]"
check "state directory is 0700 owned by the service user" "[ \"\$(stat -c '%a %U' /var/lib/anaveshak)\" = '700 anaveshak' ]"
check "agent.json is HTTPS-only and points at the supplied CA" "grep -q '\"control_plane_url\": \"https://cp.example:8443\"' /etc/anaveshak/agent.json && [ -f /etc/anaveshak/server_ca.pem ]"
check "systemd unit placed but NOT enabled or started" "[ -f /etc/systemd/system/anaveshak-agent.service ] && [ ! -e /etc/systemd/system/multi-user.target.wants/anaveshak-agent.service ]"
check "installer did not enroll (no enrollment state exists)" "[ -z \"\$(ls -A /var/lib/anaveshak)\" ]"

# ---- the installed agent runs as the unprivileged user from the installed location
OUT=$(runuser -u anaveshak -- env PYTHONPATH=/opt/anaveshak ANAVESHAK_AGENT_CONFIG=/etc/anaveshak/agent.json python3 -m anaveshak_agent version 2>&1); check "installed agent starts as the service user and reports its version" "echo \"\$OUT\" | grep -Eq '^[0-9]+\\.[0-9]+\\.[0-9]+\$'"
runuser -u anaveshak -- env PYTHONPATH=/opt/anaveshak python3 -m anaveshak_agent --config /etc/anaveshak/agent.json status >/tmp/o 2>&1; check "status before enrollment says not enrolled (exit 3), and writes nothing" "[ \$? -eq 3 ] && [ -z \"\$(ls -A /var/lib/anaveshak)\" ]"
runuser -u anaveshak -- sh -c 'echo x > /opt/anaveshak/anaveshak_agent/evil.py' >/dev/null 2>&1; check "the service user cannot modify the installed code" "[ ! -e /opt/anaveshak/anaveshak_agent/evil.py ]"

# ---- the command and the pinned release key
OUT=$(runuser -u anaveshak -- anaveshak-agent version 2>&1); check "the anaveshak-agent command runs the installed agent as the service user" "echo \"\$OUT\" | grep -Eq '^[0-9]+\\.[0-9]+\\.[0-9]+\$'"
mkdir -p /tmp/shadow/anaveshak_agent && echo 'raise SystemExit("shadowed")' > /tmp/shadow/anaveshak_agent/__init__.py
check "the command ignores a package in the current directory and PYTHONPATH" "(cd /tmp/shadow && PYTHONPATH=/tmp/shadow anaveshak-agent version >/dev/null 2>&1)"
check "the command is root-owned and not writable by group/other" "[ \"\$(stat -c '%a %U' /usr/local/bin/anaveshak-agent)\" = '755 root' ]"
check "no release key is pinned unless asked for" "! grep -q release_keys /etc/anaveshak/agent.json"
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n' > '/release key.pem'
sh ./install.sh --control-plane https://cp.example:8443 --ca /ca.pem --release-key '/release key.pem' >/tmp/o 2>&1; check "install with --release-key succeeds" "[ \$? -eq 0 ]"
check "the key is pinned in the root-owned configuration" "python3 -c 'import json; k = json.load(open(\"/etc/anaveshak/agent.json\"))[\"release_keys\"]; assert len(k) == 1 and \"BEGIN PUBLIC KEY\" in k[0]'"
sh ./install.sh --control-plane https://cp.example:8443 --ca /ca.pem --release-key /ca.pem >/tmp/o 2>&1; check "refuses a --release-key that is not a public key" "[ \$? -eq 2 ]"

# ---- uninstall
sh ./uninstall.sh >/tmp/o 2>&1; check "uninstall succeeds" "[ \$? -eq 0 ]"
check "uninstall removed code, config, state, unit and user" "[ ! -e /opt/anaveshak ] && [ ! -e /etc/anaveshak ] && [ ! -e /var/lib/anaveshak ] && [ ! -e /etc/systemd/system/anaveshak-agent.service ] && [ ! -e /usr/local/bin/anaveshak-agent ] && ! id anaveshak >/dev/null 2>&1"
check "uninstall tells the operator to revoke the agent in the control plane" "grep -qi revoke /tmp/o"

echo "FAILS=$fails"
[ "$fails" -eq 0 ]
