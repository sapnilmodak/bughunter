# Production Operations

## Health Checks

Check these daily during pilots:

```bash
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs --tail=100 api
docker compose -f docker-compose.prod.yml logs --tail=100 frontend
```

HTTP checks:

- `/api/v1/health`
- `/api/v1/ready`
- `/api/v1/metrics` if enabled

## Backup

Back up:

- PostgreSQL database.
- Redis data if used for durable state.
- `/app/storage` volume.
- `.env` stored securely in password manager or secrets vault.

Example database backup:

```bash
docker compose -f docker-compose.prod.yml exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > anaveshak-backup.sql
```

Example storage backup:

```bash
docker run --rm -v bug_huinter_api_storage:/data -v "$PWD:/backup" alpine tar czf /backup/anaveshak-storage.tgz /data
```

Adjust volume names to the actual deployment.

## Restore

1. Stop API/frontend.
2. Restore database.
3. Restore storage volume.
4. Start stack.
5. Run health checks.
6. Confirm login and report access.

## Log Rotation

Configure host log rotation for:

- Docker container logs.
- `./logs` bind mount.
- Reverse proxy logs.

Recommended retention:

- Pilot: 30 days.
- Production: 90 days or customer policy.

## Monitoring

Minimum alerts:

- API container down.
- Frontend container down.
- PostgreSQL down.
- Redis down.
- Disk usage above 80 percent.
- Repeated 5xx errors.
- Long-running scans stuck beyond expected window.

## Update Process

1. Announce maintenance window.
2. Back up database and storage.
3. Save current release tag/version.
4. Deploy new release.
5. Run bootstrap/migrations.
6. Run smoke tests.
7. Keep rollback artifact ready.

## Rollback

Rollback requires:

- Previous source/build.
- Previous `.env`.
- Database backup if migration is not backward-compatible.
- Storage backup if schema/file layout changed.

## Support Workflow

For support tickets capture:

- Deployment version or commit.
- Browser and route.
- Scan ID or report ID.
- Timestamp and timezone.
- Relevant logs.
- Expected vs actual behavior.
- Whether target was production or staging.

