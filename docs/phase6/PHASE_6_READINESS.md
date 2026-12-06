# Phase 6 readiness (audit 2026-11-25)

This is the audit taken **before** implementation; the table below describes that starting point. What was built afterwards is in `PHASE_6_COMPLETION_REPORT.md`.

Method: a read-only code audit, with the blocking findings re-read by hand; environment probes run in Docker. "VERIFIED_READY" means code **and** tests exist; the earlier phases' test results are in their completion reports.

## Dependencies
| Dependency | Status | Basis |
|---|---|---|
| Phase 0 platform (auth, RBAC, tenancy, workers, metrics) | VERIFIED_READY | existing suites; whole-repo run 2026-11-23: 2418 pass, 3 known failures |
| Phase 1 intelligence core (`ic_assets`, `ic_findings`, ingest) | VERIFIED_READY | `tests/intelligence`. Asset/finding oriented, one transaction per record: **not** suitable for raw telemetry |
| Phase 2 identity + attack graph | VERIFIED_READY | existing suites |
| Phase 3 AI reasoning | PARTIAL | local provider only (Ollama, compose profile off), per-workspace opt-in, closed list of purposes; a running model was not checked |
| 4A campaign governance, evidence | VERIFIED_READY | `tests/campaigns` |
| 4B operations / sessions | VERIFIED_READY | `tests/redteam_ops` |
| 4C validation modules | VERIFIED_READY | `tests/validation` |
| 4D execution engine | **MISSING** | never built |
| 4E evidence integrity, replay, graph links | VERIFIED_READY | `tests/evidence_intel`; `link_result` needs a validation result, so detection outcomes need their own link table |
| 4F unified workspace | **MISSING** | never built |
| Phase 5 agent framework | PARTIAL | `docs/phase5/PHASE_5_COMPLETION_REPORT.md` (Windows blocked) |
| MITRE ATT&CK data | PARTIAL / unusable for coverage | `threat_intel/mitre_catalog.py` hardcodes ~22 techniques; `attack_sync.py` drops tactics, sub-technique parents, detection data and the dataset version |
| Existing purple team (`siorf/purple_team`) | PARTIAL | had **no campaign gate** and **no run tenancy** (both fixed in this phase, see below; scenario tables stay global) |
| Sigma / Suricata / SIEM query engines, rule registry | MISSING | no pySigma, no Suricata |
| YARA | PARTIAL | `yara-python` 4.5.4 present in the image but installed best-effort and unpinned |
| SIEM/EDR connectors | MISSING | "splunk"/"elastic"/"crowdstrike" entries are generic HTTP probes; no query, pagination or ingest |
| Telemetry model / ingestion | MISSING | nothing to reuse |
| Report primitives | PARTIAL, reusable | formula-safe CSV and PDF helpers, async export jobs |

## Environment (probed)
* Official ATT&CK STIX **20.1** (Enterprise, Mobile, ICS) is downloadable from `mitre-attack/attack-stix-data`. v20 uses *detection strategies* and *analytics* in addition to data components.
* In the platform image: `yara` 4.5.4, `reportlab`, `defusedxml`, `jsonschema`. Missing: pySigma, Suricata, Zeek.
* A local OpenSearch 2.11 image exists (usable as a real SIEM-like integration target). **No Splunk, Microsoft Sentinel, Defender, CrowdStrike, Palo Alto or Fortinet instance is available**: those connectors cannot be verified here and will be BLOCKED.

## Pre-existing security issues found during the audit
1. **Fixed:** purple-team phase execution bypassed campaign governance; it now calls the same gate as scans, and the run page offers an authorizing-campaign selector (type-checked; not browser-verified).
2. **Partly fixed:** integration responses and probe messages now mask secrets, and saving a masked value keeps the stored one. **Still open:** secrets are stored unencrypted, and integrations are instance-wide (no workspace column).
3. **Fixed:** legacy purple-team runs record owner and workspace and are visible to the owner, workspace members and admins. Runs created before this change have no owner and are admin-only. Custom scenarios remain global.
4. **Fixed:** scheduled runs pass the campaign gate (`workspace_id` + `campaign_id` in `scan_config`); a denied run is skipped and the schedule advances.
5. **Fixed for integrations and webhooks:** `siorf/utils/safe_http.py` (resolve, pin, no redirects, size cap; private networks only via `OUTBOUND_ALLOWED_PRIVATE_NETWORKS`). Other outbound HTTP code in the platform does not use it. Also fixed on the way: the Jira client could not make requests, and delete endpoints that read `Database.execute(...).rowcount` answered 500.
