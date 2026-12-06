# Phase 2 Enterprise Lifecycle And CI Gate

Phase 2 connects scanner output to the workflow an enterprise team expects:
triage, ownership, SLA, risk acceptance, retest, CI policy gates, and
lifecycle-aware security exports.

## Finding Lifecycle

Supported lifecycle statuses:

- `open`
- `in-progress`
- `triaged`
- `accepted-risk`
- `false-positive`
- `fixed`
- `retest-needed`
- `verified`

`accepted-risk` requires either `risk_acceptance_reason` or `comment`.

Lifecycle metadata:

- `fingerprint`: stable finding identity for retests and allowlists
- `owner`: analyst or team responsible for remediation
- `due_date`: epoch seconds used for SLA gates
- `sla_policy`: label such as `critical-7d` or `medium-30d`
- `tags`: comma-style workflow labels
- `risk_acceptance_reason`: required for accepted risk
- `resolution_summary`: fix or retest notes

## Useful API Calls

Update lifecycle:

```bash
curl -X PUT "$ANAVESHAK_API_URL/api/v1/findings/$SCAN_ID/$FINDING_INDEX/status" \
  -H "Authorization: Bearer $ANAVESHAK_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "triaged",
    "owner": "appsec",
    "due_date": 1893456000,
    "sla_policy": "critical-7d",
    "tags": ["internet-facing", "customer-data"]
  }'
```

Lifecycle summary:

```bash
curl "$ANAVESHAK_API_URL/api/v1/findings/lifecycle/summary" \
  -H "Authorization: Bearer $ANAVESHAK_API_KEY"
```

Filter overdue active findings:

```bash
curl "$ANAVESHAK_API_URL/api/v1/findings?overdue_only=true&status=triaged,retest-needed" \
  -H "Authorization: Bearer $ANAVESHAK_API_KEY"
```

## CI Policy Gate

Default policy behavior ignores closed or explicitly accepted findings:

- `accepted-risk`
- `false-positive`
- `fixed`
- `verified`

Example:

```bash
python scripts/anaveshak_cli.py \
  --api-url "$ANAVESHAK_API_URL" \
  scan \
  --target "$SCAN_TARGET" \
  --wait \
  --max-severity high \
  --fail-on-sla-breach \
  --allowed-fingerprints anaveshak-allowed-fingerprints.txt \
  --policy-output anaveshak-policy-summary.json \
  --output anaveshak-scan-summary.json
```

Exit codes:

- `0`: scan completed and policy passed
- `1`: active finding violated severity or SLA policy
- `2`: scan, timeout, usage, or connection error

## Exports

Scanner module runs support:

- SARIF: `/api/v1/scanner-modules/runs/{run_id}/export.sarif`
- JUnit: `/api/v1/scanner-modules/runs/{run_id}/export.junit.xml`
- GitLab SAST: `/api/v1/scanner-modules/runs/{run_id}/export.gitlab-sast.json`

Lifecycle-suppressed findings are excluded by default. Include them for audit
archives with:

```bash
python scripts/anaveshak_cli.py export \
  --run-id "$RUN_ID" \
  --format sarif \
  --include-suppressed \
  --output anaveshak-full.sarif
```

## Verification

Run:

```powershell
.\scripts\phase2_smoke_check.ps1
```
