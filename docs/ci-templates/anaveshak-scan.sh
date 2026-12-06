#!/usr/bin/env bash
#
# Anaveshak commit scanner (developer-private).
# Scans the current working tree and delivers the developer their OWN findings
# via the job log + downloadable artifacts. It never posts to a PR/MR.
#
# Required env (set as masked CI variables / git-hook env):
#   ANAVESHAK_API_URL   e.g. https://anaveshak.internal   (no trailing slash)
#   ANAVESHAK_USER      service-account username (e.g. ci-scanner)
#   ANAVESHAK_PASS      service-account password
#   ANAVESHAK_WORKSPACE_ID  team workspace the audit belongs to; the service
#                       account must be a member of it
#
# Optional env:
#   ANAVESHAK_FAIL_ON   never | review | blocked   (default: blocked)
#                       blocked = fail only on CONFIRMED high/critical
#                       review  = fail on any confirmed/needs-review finding
#                       never   = report only, always exit 0
#   ANAVESHAK_OUT_DIR   output dir for reports (default: anaveshak-report)
#   ANAVESHAK_POLL_MAX  max poll iterations x5s (default: 360 = 30 min)
#
# Exit codes: 0 = pass/report-only, 1 = gate failed, 2 = tool/transport error.
set -euo pipefail

API="${ANAVESHAK_API_URL:?set ANAVESHAK_API_URL}"
API="${API%/}"
WORKSPACE="${ANAVESHAK_WORKSPACE_ID:?set ANAVESHAK_WORKSPACE_ID}"
OUT="${ANAVESHAK_OUT_DIR:-anaveshak-report}"
FAIL_ON="${ANAVESHAK_FAIL_ON:-blocked}"
POLL_MAX="${ANAVESHAK_POLL_MAX:-360}"
mkdir -p "$OUT"

for bin in curl jq zip; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: '$bin' not installed on the runner"; exit 2; }
done

echo "==> Anaveshak login"
TOKEN=$(curl -sS -X POST "$API/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"${ANAVESHAK_USER:?}\",\"password\":\"${ANAVESHAK_PASS:?}\"}" \
  | jq -r '.access_token // empty')
[ -n "$TOKEN" ] || { echo "ERROR: login failed (check ANAVESHAK_USER / ANAVESHAK_PASS)"; exit 2; }
# Every code-audit call names the workspace; without it the API answers 422.
AUTH=(-H "Authorization: Bearer $TOKEN" -H "X-Workspace-Id: $WORKSPACE")

echo "==> Packaging working tree"
ZIP="$OUT/repo.zip"
rm -f "$ZIP"
zip -qr "$ZIP" . \
  -x '.git/*' 'node_modules/*' '*/node_modules/*' 'venv/*' '.venv/*' \
     'dist/*' 'build/*' '*/dist/*' '*/build/*' "$OUT/*"

echo "==> Starting code audit"
AID=$(curl -sS "${AUTH[@]}" -F "file=@$ZIP" "$API/api/v1/code-audit/analyze" | jq -r '.audit_id // empty')
[ -n "$AID" ] || { echo "ERROR: upload/analyze failed"; exit 2; }
echo "    audit_id = $AID"

echo "==> Waiting for completion"
STATUS=""
for _ in $(seq 1 "$POLL_MAX"); do
  STATUS=$(curl -sS "${AUTH[@]}" "$API/api/v1/code-audit/$AID/progress" | jq -r '.status // empty')
  case "$STATUS" in
    completed) break ;;
    failed)    echo "ERROR: audit failed server-side"; exit 2 ;;
  esac
  sleep 5
done
[ "$STATUS" = "completed" ] || { echo "ERROR: audit did not finish in time"; exit 2; }

echo "==> Fetching reports"
curl -sS "${AUTH[@]}" "$API/api/v1/code-audit/$AID/export.sarif" -o "$OUT/anaveshak.sarif"
curl -sS "${AUTH[@]}" "$API/api/v1/code-audit/$AID/export.xlsx"  -o "$OUT/anaveshak-report.xlsx"
curl -sS "${AUTH[@]}" "$API/api/v1/code-audit/$AID"              -o "$OUT/anaveshak-result.json"

echo ""
echo "================ YOUR FINDINGS (this commit) ================"
jq -r '
  (.results.pr_comments // .pr_comments // .results.findings // [])[]
  | "[\((.severity // "?")|ascii_upcase)] \(.confidence // "needs_review") \(.file):\(.line)\n  \(.issue // .description)\n  impact: \(.impact)\n  fix:    \(.fix_suggestion // .fix)\n"
' "$OUT/anaveshak-result.json" 2>/dev/null || echo "(no findings parsed)"
echo "============================================================"
echo "Full report: $OUT/anaveshak-report.xlsx   SARIF: $OUT/anaveshak.sarif"

# ---- Gate (replicates deep_review.ci_gate: only CONFIRMED high/critical block) ----
BLOCK=$(jq '[ (.results.pr_comments // .pr_comments // [])[]
  | select(.confidence=="confirmed" and ((.severity=="critical") or (.severity=="high"))) ] | length' \
  "$OUT/anaveshak-result.json" 2>/dev/null || echo 0)
OPEN=$(jq '[ (.results.pr_comments // .pr_comments // [])[] ] | length' \
  "$OUT/anaveshak-result.json" 2>/dev/null || echo 0)
echo "Confirmed blocking: $BLOCK   Total findings: $OPEN"

case "$FAIL_ON" in
  never)  echo "FAIL_ON=never -> report only"; exit 0 ;;
  review) if [ "$OPEN" -gt 0 ]; then echo "GATE FAILED ($OPEN open items)"; exit 1; fi ;;
  *)      if [ "$BLOCK" -gt 0 ]; then echo "GATE FAILED ($BLOCK confirmed high/critical)"; exit 1; fi ;;
esac
echo "GATE PASSED"
exit 0
