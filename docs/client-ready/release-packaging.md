# Release Packaging

Use this before sending a build, demo VM, or private deployment package.

## Release Rules

- Package from a clean release branch or tag.
- Do not include `.env`.
- Do not include local databases.
- Do not include uploaded client files.
- Do not include private keys.
- Do not include personal temp files or large old zips.

## Pre-Release Commands

```powershell
git status --short
npm --prefix frontend run type-check
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m pytest tests/api tests/controller -q
```

Use `scripts/release_readiness_check.ps1` for a guided local check.

## Package Contents

Include:

- Source or container images depending contract.
- `.env.example`.
- `docker-compose.prod.yml`.
- `Dockerfile` and `frontend/Dockerfile`.
- `docs/client-ready`.
- CI templates if part of the deal.
- Release notes.

Exclude:

- `.env`
- `siorf.db`
- `logs/`
- `storage/`
- `backups/`
- `*.pem`
- Old deployment zips
- Personal screenshots unless approved

## Release Note Template

```text
Release: Anaveshak private deployment <version>
Date: YYYY-MM-DD
Commit: <commit-sha>

Highlights:
- ...

Validated:
- Frontend type-check: pass/fail
- Frontend build: pass/fail
- Backend API/controller tests: pass/fail
- Docker compose config: pass/fail

Known limitations:
- See docs/client-ready/known-limitations.md

Upgrade notes:
- ...
```

