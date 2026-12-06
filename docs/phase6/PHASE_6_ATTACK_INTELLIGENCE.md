# ATT&CK intelligence, technique mapping and threat profiles (increment 1)

## Source and integrity
* Only the official repository `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/` is contacted: fixed URL prefix, redirects refused, size cap 120 MB, generic User-Agent.
* Air-gapped installations set `ATTACK_OFFLINE_DIR` to a directory holding the official `index.json` and `<domain>-<version>.json` files.
* Each import records source URL, publisher modification time, SHA-256, size and statistics. MITRE publishes no signature for these files, so integrity rests on HTTPS to the official repository (or on the operator's offline copy).

## Parsing rules (`siorf/purpleops/attack/stix.py`)
A bundle is **rejected** if it is not a STIX bundle, declares no collection version or a different one than requested, has duplicate or malformed ids, malformed technique ids, no tactics or techniques, or techniques that reference undefined tactics. Dangling relationships, techniques without id or tactic and parent mismatches are **reported** in the dataset statistics. Names, descriptions, relationships and references are stored as published; nothing is generated.

## Versioning
`px_attack_datasets` (`importing` → `active` → `superseded`, or `failed`), one active dataset per domain (enforced by a partial unique index). A dataset becomes visible only after stored row counts equal parsed counts. A failed import removes its partial rows and leaves the previous version active. Older versions stay queryable (`?version=`), can be re-activated, and `GET /diff` lists added, newly revoked, newly deprecated, removed, renamed and re-tacticised techniques. ATT&CK is global reference data; only a platform administrator can synchronize.

"Incremental synchronization": the index is read first and nothing is downloaded when the active version and publication time are unchanged. The published files are full bundles, so there is no record-level delta.

## Mapping (`px_technique_mappings`, tenant scoped)
Subject kinds: finding, vulnerability, asset, identity, graph element, validation module, detection rule, security control, telemetry source, scenario, observation. **Only finding and asset ids are checked to exist** in the workspace today; the response says so (`subject_verified_to_exist`). Sources: manual, AI suggestion, imported, rule metadata; every new mapping is `suggested`. `verified` requires a reviewer other than the author, a methodology and evidence (artifact ids must exist in the workspace). Revoked or deprecated techniques cannot be mapped; after a dataset change affected mappings become `stale` and are never re-pointed automatically. A mapping never means executed or detected.

## Threat profiles
A profile selects published groups and campaigns, plus analyst-added techniques that must carry an http(s) reference. The assessment lists only documented technique relationships with their sources, published mitigations, detection strategies and log sources, and what the workspace has *mapped* to each technique. It reports mapping gaps, **not coverage**, and produces no attack sequence.

## API
`/api/v1/attack-intelligence`: `GET datasets, tactics, techniques, techniques/{id}, groups, campaigns, entities/{id}, diff`, `POST sync` (`purple:admin`). Reads need `purple:read`. (The pre-existing `/oob/*` and `/ml/features` routes under the same prefix are unchanged.)
`/api/v1/purple-team`: `GET|POST mappings`, `GET mappings/{id}`, `POST mappings/{id}/review`, `GET|POST threat-profiles`, `GET threat-profiles/{id}`, `GET threat-profiles/{id}/assessment` (`purple:read` / `purple:write`, workspace membership required).

## Verified (2026-11-25)
* Official bundles: Enterprise **19.1 → 20.1** upgrade (20.1: 227 techniques, 479 sub-techniques, 21 822 relationships, 9 techniques added, matched against an independent reading of the raw JSON), Mobile 20.1 (78/47), ICS 20.1 (78/26).
* SQLite and PostgreSQL 15; migration 041 up / down to 040 / up.
* Import time in this environment: about 1.4 s (SQLite) and 3.4 s for both versions (PostgreSQL), from local files; download time not measured.

## Not done in this increment
No scheduled synchronization (manual `POST /sync`; the UI has no sync button either). Coverage, the matrix screen and the Navigator layer export were added in later increments (`PHASE_6_COVERAGE_METHODOLOGY.md`). The older curated catalogue in `siorf/threat_intel/mitre_catalog.py` still exists and is still used by the threat-model feature; it has not been switched to this dataset.
