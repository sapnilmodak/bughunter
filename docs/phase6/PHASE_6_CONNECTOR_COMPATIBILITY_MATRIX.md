# Connector compatibility (what was run, 2026-11-25)

| Product / interface | Status | Evidence / reason |
|---|---|---|
| OpenSearch 2.11.1 | **VERIFIED** | TLS with a test CA, basic auth, read-only role: connection test, field check, query validation, sync, wrong password and untrusted certificate (`test_e2e_opensearch.py`) |
| API key / bearer auth on OpenSearch | UNVERIFIED | implemented, not run against OpenSearch |
| Elasticsearch 8.15.3 | **VERIFIED** | TLS, read-only user: health, sync with paging, Lucene / ES\|QL / EQL validation and tests (`test_real_elasticsearch.py`); Elastic Security as a product was not run |
| Generic REST (GET, JSON, cursor paging) | VERIFIED against a local test server only | each real API needs its own check |
| Push: webhook JSON, syslog lines | VERIFIED against the platform endpoint | gateway tests |
| Push: OTLP/JSON logs | VERIFIED once | output of a real OpenTelemetry collector was ingested (manual check) |
| Suricata EVE JSON, Zeek JSON | VERIFIED once | output of real Zeek and Suricata runs on test captures was parsed (manual check); no live sensor feed |
| Wazuh | PARTIAL | alert format parsed from a synthetic record; no Wazuh install |
| Splunk | **IMPLEMENTED, UNVERIFIED** | adapter built against Splunk's own documented REST API (`POST /services/search/jobs` with `exec_mode=blocking`, then `GET /services/search/jobs/{sid}/results`, both `output_mode=json`); basic/bearer auth; no live Splunk instance to run it against |
| Microsoft Sentinel | **IMPLEMENTED, UNVERIFIED** | adapter built against the Azure Monitor Log Analytics query API (`POST /v1/workspaces/{id}/query` against the `SecurityAlert` table, a fixed server-built KQL string) with Azure AD v2 client-credentials auth; no live Sentinel workspace/tenant to run it against |
| Microsoft Defender | **IMPLEMENTED, UNVERIFIED** | adapter built against the Microsoft Graph Security API (`GET /v1.0/security/alerts_v2`) with Azure AD v2 client-credentials auth; no live Defender tenant to run it against |
| CrowdStrike Falcon | **IMPLEMENTED, UNVERIFIED** | adapter built against the Falcon Alerts API (OAuth2 client-credentials `POST /oauth2/token`, then `GET /alerts/queries/alerts/v2` + `POST /alerts/entities/alerts/v2`); no live Falcon tenant to run it against |
| Palo Alto Networks | **IMPLEMENTED, UNVERIFIED** | adapter built against the PAN-OS XML API's log job endpoint (`GET /api/?type=log`, async job, polled via `action=get&job-id=`) with an `X-PAN-KEY` API-key header; no live firewall/Panorama to run it against |
| Fortinet | **IMPLEMENTED, UNVERIFIED** | adapter built against the FortiOS REST API's log monitor endpoint (`GET /api/v2/monitor/log/{log-type}/select`) with a bearer API token; no live FortiGate/FortiAnalyzer to run it against |
| Syslog network listener, OTLP gRPC receiver | MISSING | a forwarder must post to the push endpoint |

"IMPLEMENTED, UNVERIFIED" (`status: "implemented_unverified"` in `siorf.purpleops.connectors.adapters.COMPATIBILITY`) means the request building, auth-header construction and response
parsing were written against that vendor's own officially documented read-only REST API and are covered by request-construction unit tests
(`tests/purpleops/test_connector_adapters_new_vendors.py`) against a stubbed HTTP client -- the same tier as the existing `elasticsearch` adapter above. It is explicitly **not** "verified":
there is no real tenant, workspace or device for any of these six vendors in this environment, and the code has never been run against one. `COMPATIBILITY[vendor]["against"]` is `None`
for all six, by design, so this cannot be read as a live-instance check. All six of the vendors named for this work turned out to have a real, documented, server-side read-only REST
surface, so none were left in `NOT_IMPLEMENTED`; what remains in `NOT_IMPLEMENTED` (below) are platform-side gaps (listeners/receivers that do not exist here, or wazuh-as-indexer), not a
vendor REST API that cannot be reached.

Each new adapter's record format (`splunk`, `ms_sentinel`, `ms_defender`, `crowdstrike_falcon`, `pan_os`, `fortinet`) is a new, vendor-specific parser registered in
`siorf.purpleops.telemetry.normalize` (`FORMATS`/`_PARSERS`), following the same pattern as the existing `wazuh`/`suricata_eve`/`zeek` vendor formats -- not the generic/ECS shape, because
none of these vendors' native record shapes match it. See `docs/phase6/PHASE_6_SIEM_QUERY_LANGUAGES.md` for the separate SPL/KQL/ES\|QL/EQL *query-text* validators, which are unrelated to
connector/event-retrieval status above.

OpenSearch 2.11.1's bundled demo certificates have expired; the tests generated their own CA and node certificate.
