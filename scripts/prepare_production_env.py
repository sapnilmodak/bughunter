#!/usr/bin/env python3
"""Create or repair production-only secrets in a local SIORF .env file.

The .env file is ignored by Git.  Existing non-empty values are retained,
making this safe to re-run before a deployment.  Pass explicit administrator
credentials; they are intentionally never generated into source control.
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from cryptography.fernet import Fernet


REQUIRED = {
    "ENVIRONMENT": "production",
    "DATABASE_TYPE": "postgresql",
    "JWT_SECRET_KEY": lambda: secrets.token_urlsafe(48),
    "CREDENTIAL_ENCRYPTION_KEY": lambda: Fernet.generate_key().decode(),
    "SIORF_DUMMY_PASSWORD_HASH": lambda: secrets.token_hex(32),
    "POSTGRES_USER": "siorf",
    "POSTGRES_PASSWORD": lambda: secrets.token_urlsafe(32),
    "POSTGRES_DB": "siorf",
    "REDIS_PASSWORD": lambda: secrets.token_urlsafe(32),
    "SIORF_ENABLE_DEV_USER": "false",
    "SIORF_ANONYMOUS_ACCESS": "false",
    "UVICORN_WORKERS": "2",
}


def parse_env(path: Path) -> tuple[list[str], dict[str, int], dict[str, str]]:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    positions: dict[str, int] = {}
    values: dict[str, str] = {}
    for index, line in enumerate(lines):
        if line and not line.lstrip().startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            positions[key] = index
            values[key] = value
    return lines, positions, values


def set_value(lines: list[str], positions: dict[str, int], key: str, value: str, replace: bool = False) -> None:
    if key in positions:
        if replace or not lines[positions[key]].split("=", 1)[1]:
            lines[positions[key]] = f"{key}={value}"
        return
    positions[key] = len(lines)
    lines.append(f"{key}={value}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--admin-username", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--frontend-domain", help="For example: app.example.com; defaults to existing .env value")
    parser.add_argument("--api-domain", help="For example: api.example.com; defaults to existing .env value")
    parser.add_argument("--acme-email", help="Defaults to existing .env value")
    args = parser.parse_args()
    if len(args.admin_password) < 16:
        parser.error("--admin-password must contain at least 16 characters")

    path = Path(args.env_file)
    lines, positions, values = parse_env(path)
    frontend_domain = args.frontend_domain or values.get("FRONTEND_PUBLIC_DOMAIN", "")
    api_domain = args.api_domain or values.get("API_PUBLIC_DOMAIN", "")
    acme_email = args.acme_email or values.get("TRAEFIK_ACME_EMAIL", "")
    if not frontend_domain or not api_domain or not acme_email:
        parser.error("frontend domain, API domain, and ACME email must be supplied or already set in .env")
    for key, default in REQUIRED.items():
        value = default() if callable(default) else default
        set_value(lines, positions, key, value)

    postgres_user = values.get("POSTGRES_USER") or "siorf"
    postgres_password = values.get("POSTGRES_PASSWORD") or lines[positions["POSTGRES_PASSWORD"]].split("=", 1)[1]
    postgres_db = values.get("POSTGRES_DB") or "siorf"
    redis_password = values.get("REDIS_PASSWORD") or lines[positions["REDIS_PASSWORD"]].split("=", 1)[1]
    set_value(lines, positions, "DATABASE_URL", f"postgresql://{postgres_user}:{postgres_password}@postgres:5432/{postgres_db}", replace=True)
    set_value(lines, positions, "REDIS_URL", f"redis://default:{redis_password}@redis:6379/0", replace=True)
    set_value(lines, positions, "SIORF_BOOTSTRAP_ADMIN_ID", "bootstrap-admin")
    set_value(lines, positions, "SIORF_BOOTSTRAP_ADMIN_USERNAME", args.admin_username, replace=True)
    set_value(lines, positions, "SIORF_BOOTSTRAP_ADMIN_PASSWORD", args.admin_password, replace=True)
    set_value(lines, positions, "FRONTEND_PUBLIC_DOMAIN", frontend_domain, replace=True)
    set_value(lines, positions, "API_PUBLIC_DOMAIN", api_domain, replace=True)
    set_value(lines, positions, "NEXT_PUBLIC_API_URL", f"https://{api_domain}", replace=True)
    set_value(lines, positions, "NEXT_PUBLIC_WS_URL", f"wss://{api_domain}", replace=True)
    set_value(lines, positions, "CORS_ORIGINS", f"https://{frontend_domain}", replace=True)
    set_value(lines, positions, "TRAEFIK_ACME_EMAIL", acme_email, replace=True)
    set_value(lines, positions, "TRAEFIK_CERT_RESOLVER", "letsencrypt")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Prepared {path}; secrets remain local and are not printed.")


if __name__ == "__main__":
    main()
