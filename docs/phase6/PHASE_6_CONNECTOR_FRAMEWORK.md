# Connector framework

* **Read-only by construction.** Adapters build every request path themselves. OpenSearch uses `GET /`, `_search`, `_validate/query`, `_field_caps` on the configured index. System indices (leading dot) cannot be configured.
* **Least privilege.** Give the connector a read-only account. The acceptance test used a role limited to read, mappings, query validation and field capabilities on one index; a write with those credentials returned 403.
* **Credentials** are encrypted with `CREDENTIAL_ENCRYPTION_KEY` (Fernet), never returned or logged. Changing the address or CA requires entering them again. Rotation replaces the whole set and resets health.
* **Network.** `siorf/utils/safe_http.py`: resolve once and pin, certificate verification always on (a private CA can be added, never disabled), no redirects, size cap. Private networks only through `OUTBOUND_ALLOWED_PRIVATE_NETWORKS`; link-local and metadata addresses never.
* **Errors** carry status codes, not response bodies. 429/502/503/504 are retried at most 3 times, honouring `Retry-After` up to 30 s.
* **Health** changes only after a real request (test, sync, query).
* **Incremental sync.** Window from the last complete sync minus 15 minutes; pages of 200 with `search_after`; at most 20 pages per call. The cursor advances only when the window was read completely; duplicates are absorbed by de-duplication. There is no automatic periodic sync: it is a user or API action.
* **Query execution** is `query_string` only with a time range of at most 31 days; results are redacted and not stored.

## Push sources
`POST /api/v1/purple-ingest/{source_id}` with `X-Ingest-Token` (shown once, stored hashed, rotatable). 5 MB and 1000 records per call, per-source per-minute budget (429), replay stores nothing. There is no HMAC request signature or timestamp check; protect the endpoint with TLS. The platform's global per-IP rate limit also applies to this path.

## Adding an adapter
Subclass `BaseAdapter`, implement `validate_config`, `discover`, `health`, `search`; register it in `ADAPTERS`; list it in `COMPATIBILITY` only with what was actually run.
