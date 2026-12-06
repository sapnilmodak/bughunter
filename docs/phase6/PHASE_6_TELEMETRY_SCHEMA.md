# Telemetry schema (`px_events`)

Field names follow ECS meaning where one exists. This is a flat, platform-specific model, not an OCSF implementation.

| Field | Meaning |
|---|---|
| `event_id`, `source_event_id` | platform id; the id given by the source |
| `workspace_id`, `source_id`, `control_id` | tenant, telemetry source, security control |
| `category` | authentication, identity, process, network, dns, firewall, endpoint_alert, ids_alert, cloud_audit, application, configuration, control_action, other |
| `event_type`, `severity`, `outcome` | severity: info..critical; outcome: success, failure, blocked, allowed, unknown |
| `event_time`, `ingested_at` | epoch seconds UTC |
| `asset_id`, `asset_ref`, `identity_ref` | asset matched from `ic_asset_identifiers` by asset_ref, host or destination address |
| `rule_ref`, `src_ip`, `dst_ip`, `host`, `user_name`, `process_name`, `correlation_ref` | correlation inputs |
| `techniques`, `campaign_id`, `validation_id` | only as stated by the source |
| `raw`, `raw_sha256` | the whole record with secrets redacted; SHA-256 of the record **as received** |
| `notes`, `redactions` | normalization assumptions; number of redactions |

## Formats
`generic`, `ecs`, `suricata_eve`, `zeek`, `wazuh`, `syslog` (RFC 5424 and 3164), `otlp` (OTLP/JSON logs).

## Rules
* No usable timestamp, a time more than one day ahead, a record over 64 KB, or an unreadable record: **dead letter** with the reason. Naive timestamps are read as UTC and noted.
* De-duplication: per source, by source event id, otherwise by content hash.
* Unknown fields stay in `raw`.
* Redaction is by field name, per-source `redact_fields` and value patterns, applied before storage (dead letters too). It cannot recognise every secret in free text.
* Dead letters can be retried at most 5 times from the redacted payload, or discarded.
* Retention per source (1-3650 days); events cited by a correlation are kept. Purge runs in the optional scheduler or by API.
* Telemetry correlates to validations; ATT&CK tags on events are not verified mappings.
