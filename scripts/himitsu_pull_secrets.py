#!/usr/bin/env python3
"""
Pulls this project's real secrets (DB password, JWT key, API keys, etc.)
from Himitsu Vault and writes/updates them in .env, in place, leaving every
other (non-secret) line in .env untouched.

Run by scripts/himitsu-up.sh / himitsu-up.ps1 BEFORE `docker compose up` --
not from inside a container. This matters because docker-compose.yml itself
substitutes ${POSTGRES_PASSWORD} / ${REDIS_PASSWORD} while building the
postgres/redis service definitions, before any container starts, so those
values have to already be sitting in .env on the host by the time
`docker compose up` runs.

Logs in fresh via AppRole every single run, so there is never a stored
token to go stale -- only the AppRole role_id/secret_id (from .env.himitsu,
never committed) need to stay valid.

To pull an additional secret path later, add it to HIMITSU_SECRET_PATHS
(comma-separated) in .env.himitsu -- nothing in this script needs to change.
"""
import json
import os
import sys
import urllib.error
import urllib.request

HIMITSU_URL = os.environ.get("HIMITSU_URL", "").strip()
ROLE_ID = os.environ.get("HIMITSU_ROLE_ID", "").strip()
SECRET_ID = os.environ.get("HIMITSU_SECRET_ID", "").strip()
SECRET_PATHS = [
    p.strip()
    for p in os.environ.get("HIMITSU_SECRET_PATHS", "bughunter/prod/secrets").split(",")
    if p.strip()
]
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_FILE = os.environ.get("HIMITSU_ENV_FILE", os.path.join(PROJECT_ROOT, ".env"))
TIMEOUT = 10


def _request(method, path, token=None, body=None):
    url = HIMITSU_URL.rstrip("/") + path
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def login():
    if not ROLE_ID or not SECRET_ID:
        print("ERROR: HIMITSU_URL is set but HIMITSU_ROLE_ID / HIMITSU_SECRET_ID are missing "
              "(check .env.himitsu).", file=sys.stderr)
        sys.exit(1)
    resp = _request("POST", "/v1/auth/approle/login", body={"role_id": ROLE_ID, "secret_id": SECRET_ID})
    token = resp.get("access_token")
    if not token:
        print(f"ERROR: AppRole login succeeded but no access_token in response: {resp}", file=sys.stderr)
        sys.exit(1)
    return token


def fetch_secrets(token):
    merged = {}
    for path in SECRET_PATHS:
        resp = _request("GET", f"/v1/secrets/{path}?purpose=automation", token=token)
        try:
            fields = json.loads(resp["value"])
        except (KeyError, TypeError, ValueError) as exc:
            print(f"ERROR: could not parse secret at {path!r}: {exc}", file=sys.stderr)
            sys.exit(1)
        merged.update(fields)
    return merged


def write_env(secrets):
    """Rewrite ENV_FILE in place: existing KEY=... lines matching a fetched
    secret are replaced with the fresh value; every other line (the ~230
    non-secret settings) is left exactly as-is. Any fetched secret that has
    no existing line yet is appended at the end."""
    lines = []
    seen = set()
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.rstrip("\n")
                key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
                if key in secrets:
                    lines.append(f"{key}={secrets[key]}")
                    seen.add(key)
                else:
                    lines.append(line)
    missing = {k: v for k, v in secrets.items() if k not in seen}
    if missing:
        lines.append("")
        lines.append("# --- injected by scripts/himitsu_pull_secrets.py ---")
        for key, value in missing.items():
            lines.append(f"{key}={value}")
    with open(ENV_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def main():
    if not HIMITSU_URL:
        print("HIMITSU_URL not set (no .env.himitsu?) -- skipping Himitsu Vault fetch, using .env as-is.")
        return
    try:
        token = login()
        secrets = fetch_secrets(token)
    except (urllib.error.URLError, urllib.error.HTTPError) as exc:
        print(f"ERROR: could not reach Himitsu Vault at {HIMITSU_URL}: {exc}", file=sys.stderr)
        sys.exit(1)
    write_env(secrets)
    print(f"Himitsu Vault: refreshed {len(secrets)} secret(s) in {ENV_FILE} "
          f"(from {len(SECRET_PATHS)} path(s)).")


if __name__ == "__main__":
    main()
