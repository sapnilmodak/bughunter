# Phase 3 Authenticated Browser DAST

Phase 3 starts by turning browser-based DAST from a capability into a
proof-producing workflow.

## What This Slice Adds

- Browser crawl coverage report with rendered-page proof.
- Form/action inventory collected from the rendered DOM.
- XHR/fetch endpoint inventory for SPA API traffic.
- Logout link skipping and destructive-form skipping counters.
- Auth-loss detection for authenticated crawls.
- Browser login flow that works for traditional navigation and SPA same-page login.
- Coverage surfaced in scanner-module execution summaries and orchestrator discovery stats.
- Attack coverage matrix that explains each discovered item as tested, skipped, or errored.
- Login/session DOM evidence with final URL, cookie count, success indicator state, and storage-origin count.

## Scan Config

```json
{
  "discovery": {
    "browser_crawl_enabled": true,
    "browser_crawl": {
      "enabled": true,
      "headless": true,
      "max_depth": 3,
      "max_pages": 40,
      "timeout_ms": 15000
    }
  },
  "auth": {
    "mode": "browser",
    "login_url": "https://app.example.test/login",
    "username": "demo",
    "password": "secret",
    "username_selector": "input[name=email]",
    "password_selector": "input[type=password]",
    "submit_selector": "button[type=submit]",
    "success_indicator": "text=Dashboard",
    "require_cookie": true
  }
}
```

## Evidence To Look For

Discovery progress and job stats now include `browser_coverage` /
`browser_crawl_coverage`:

- `pages_attempted`
- `pages_crawled`
- `unique_urls_seen`
- `links_discovered`
- `forms_discovered`
- `form_actions`
- `browser_api_calls`
- `skipped_logout_links`
- `skipped_destructive_forms`
- `auth_loss_detected`
- `auth_loss_urls`

Authenticated browser DAST scanner-module runs include:

- `execution_summary.login_evidence`
- `execution_summary.crawl_coverage`
- `execution_summary.attack_coverage`
- `execution_summary.attack_coverage_matrix`

Each `attack_coverage_matrix` row has:

- `url`
- `method`
- `source`: `rendered_page`, `form_action`, or `browser_api_call`
- `parameters`
- `status`: `tested`, `skipped_no_parameters`, `skipped_max_endpoints`, or `error`
- `skip_reason`
- `requests_sent`
- `parameters_tested`
- `findings_count`
- `last_response_status`
- `error`

## Verification

```powershell
.\scripts\phase3_smoke_check.ps1
```
