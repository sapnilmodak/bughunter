"""Canonical schema (tables ``ic_*``), relationship-type registry and finding lifecycle rules.

Design notes
  * Existing engine tables are NOT migrated or modified. Canonical rows point back to them through ``ic_source_records``
    (engine, table, record id, payload hash); original payloads stay where they are.
  * Every row carries ``workspace_id`` (tenant scope) and every unique key is workspace-scoped.
  * Timestamps are DOUBLE PRECISION (epoch seconds): REAL is 4 bytes on PostgreSQL and cannot hold epoch seconds exactly.
  * Important queryable relationships are typed columns/tables, not JSON blobs; JSON is used only for extension attributes.
  * The same DDL strings are executed by ``IntelligenceService.ensure_schema()`` and by Alembic migration 029.
"""
from __future__ import annotations

from typing import Dict, FrozenSet, List, Tuple

SCHEMA_VERSION = 1
TS = "DOUBLE PRECISION"

TABLES: List[str] = [  # creation order (parents first); drop order is the reverse
    "ic_batches", "ic_source_records", "ic_assets", "ic_asset_identifiers", "ic_asset_observations", "ic_findings",
    "ic_finding_occurrences", "ic_finding_refs", "ic_finding_history", "ic_evidence", "ic_evidence_links",
    "ic_relationship_types", "ic_relationships", "ic_relationship_observations", "ic_events",
]

DDL: List[str] = [
    f"""CREATE TABLE IF NOT EXISTS ic_batches (
        batch_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, adapter_id TEXT NOT NULL, source_engine TEXT NOT NULL,
        status TEXT NOT NULL, idempotency_key TEXT, created_by TEXT, started_at {TS} NOT NULL, completed_at {TS},
        counts TEXT, errors TEXT, schema_version INTEGER NOT NULL DEFAULT {SCHEMA_VERSION},
        UNIQUE (workspace_id, adapter_id, idempotency_key))""",
    f"""CREATE TABLE IF NOT EXISTS ic_source_records (
        source_record_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source_engine TEXT NOT NULL, source_table TEXT NOT NULL,
        source_id TEXT NOT NULL, content_hash TEXT NOT NULL, first_ingested_at {TS} NOT NULL, last_ingested_at {TS} NOT NULL,
        batch_id TEXT REFERENCES ic_batches(batch_id),
        UNIQUE (workspace_id, source_engine, source_table, source_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_assets (
        asset_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, asset_type TEXT NOT NULL, canonical_key TEXT NOT NULL,
        display_name TEXT NOT NULL, lifecycle_status TEXT NOT NULL DEFAULT 'discovered', criticality TEXT,
        classification TEXT NOT NULL DEFAULT 'internal', attributes TEXT, first_seen {TS} NOT NULL, last_seen {TS} NOT NULL,
        created_at {TS} NOT NULL, updated_at {TS} NOT NULL, schema_version INTEGER NOT NULL DEFAULT {SCHEMA_VERSION},
        UNIQUE (workspace_id, asset_type, canonical_key))""",
    """CREATE TABLE IF NOT EXISTS ic_asset_identifiers (
        identifier_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL REFERENCES ic_assets(asset_id), workspace_id TEXT NOT NULL,
        id_type TEXT NOT NULL, id_value TEXT NOT NULL, UNIQUE (workspace_id, id_type, id_value))""",
    f"""CREATE TABLE IF NOT EXISTS ic_asset_observations (
        observation_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL REFERENCES ic_assets(asset_id), workspace_id TEXT NOT NULL,
        source_record_id TEXT NOT NULL REFERENCES ic_source_records(source_record_id), batch_id TEXT REFERENCES ic_batches(batch_id),
        observed_at {TS} NOT NULL, attributes_hash TEXT NOT NULL, attributes TEXT,
        UNIQUE (asset_id, source_record_id, attributes_hash))""",
    f"""CREATE TABLE IF NOT EXISTS ic_findings (
        finding_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, asset_id TEXT NOT NULL REFERENCES ic_assets(asset_id),
        category TEXT NOT NULL, title TEXT NOT NULL, description TEXT, severity TEXT NOT NULL, confidence TEXT NOT NULL,
        verification_status TEXT NOT NULL, lifecycle_status TEXT NOT NULL DEFAULT 'new', fingerprint TEXT NOT NULL,
        source_engine TEXT NOT NULL, first_seen {TS} NOT NULL, last_seen {TS} NOT NULL, created_at {TS} NOT NULL,
        updated_at {TS} NOT NULL, version INTEGER NOT NULL DEFAULT 1, schema_version INTEGER NOT NULL DEFAULT {SCHEMA_VERSION},
        UNIQUE (workspace_id, fingerprint))""",
    f"""CREATE TABLE IF NOT EXISTS ic_finding_occurrences (
        occurrence_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES ic_findings(finding_id), workspace_id TEXT NOT NULL,
        source_record_id TEXT NOT NULL REFERENCES ic_source_records(source_record_id), batch_id TEXT REFERENCES ic_batches(batch_id),
        observed_at {TS} NOT NULL, detail TEXT, UNIQUE (finding_id, source_record_id))""",
    """CREATE TABLE IF NOT EXISTS ic_finding_refs (
        ref_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES ic_findings(finding_id), workspace_id TEXT NOT NULL,
        ref_type TEXT NOT NULL, ref_value TEXT NOT NULL, UNIQUE (finding_id, ref_type, ref_value))""",
    f"""CREATE TABLE IF NOT EXISTS ic_finding_history (
        history_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES ic_findings(finding_id), workspace_id TEXT NOT NULL,
        from_status TEXT, to_status TEXT NOT NULL, actor TEXT NOT NULL, comment TEXT, created_at {TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ic_evidence (
        evidence_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, evidence_type TEXT NOT NULL, content_hash TEXT NOT NULL,
        size_bytes INTEGER NOT NULL, storage_kind TEXT NOT NULL, content TEXT, truncated INTEGER NOT NULL DEFAULT 0,
        classification TEXT NOT NULL DEFAULT 'internal', redaction_applied INTEGER NOT NULL DEFAULT 1,
        source_record_id TEXT REFERENCES ic_source_records(source_record_id), collected_at {TS} NOT NULL,
        verified_at {TS}, integrity_status TEXT NOT NULL DEFAULT 'unverified',
        UNIQUE (workspace_id, evidence_type, content_hash))""",
    """CREATE TABLE IF NOT EXISTS ic_evidence_links (
        link_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, evidence_id TEXT NOT NULL REFERENCES ic_evidence(evidence_id),
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL, UNIQUE (evidence_id, entity_kind, entity_id))""",
    """CREATE TABLE IF NOT EXISTS ic_relationship_types (
        rel_type TEXT PRIMARY KEY, registry_version INTEGER NOT NULL, description TEXT NOT NULL, source_kinds TEXT NOT NULL,
        target_kinds TEXT NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS ic_relationships (
        rel_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, rel_type TEXT NOT NULL REFERENCES ic_relationship_types(rel_type),
        source_kind TEXT NOT NULL, source_id TEXT NOT NULL, target_kind TEXT NOT NULL, target_id TEXT NOT NULL,
        status TEXT NOT NULL, confidence DOUBLE PRECISION NOT NULL, valid_from {TS}, valid_to {TS},
        first_observed {TS} NOT NULL, last_observed {TS} NOT NULL, created_at {TS} NOT NULL,
        UNIQUE (workspace_id, rel_type, source_id, target_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_relationship_observations (
        obs_id TEXT PRIMARY KEY, rel_id TEXT NOT NULL REFERENCES ic_relationships(rel_id), workspace_id TEXT NOT NULL,
        source_record_id TEXT NOT NULL REFERENCES ic_source_records(source_record_id), batch_id TEXT REFERENCES ic_batches(batch_id),
        observed_at {TS} NOT NULL, UNIQUE (rel_id, source_record_id))""",
    f"""CREATE TABLE IF NOT EXISTS ic_events (
        event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, schema_version INTEGER NOT NULL, workspace_id TEXT NOT NULL,
        entity_kind TEXT NOT NULL, entity_id TEXT NOT NULL, source TEXT NOT NULL, correlation_id TEXT NOT NULL, trace_id TEXT NOT NULL,
        occurred_at {TS} NOT NULL, processed_at {TS}, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at {TS} NOT NULL, last_error TEXT, dedupe_key TEXT NOT NULL, payload TEXT,
        UNIQUE (workspace_id, dedupe_key))""",
    "CREATE INDEX IF NOT EXISTS ix_ic_assets_ws_type ON ic_assets(workspace_id, asset_type, last_seen)",   # serves the default 'newest first' listing without a sort
    "CREATE INDEX IF NOT EXISTS ix_ic_assets_ws_life ON ic_assets(workspace_id, lifecycle_status)",
    "CREATE INDEX IF NOT EXISTS ix_ic_ident_asset ON ic_asset_identifiers(asset_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_obs_asset ON ic_asset_observations(asset_id, observed_at)",
    "CREATE INDEX IF NOT EXISTS ix_ic_findings_ws_status ON ic_findings(workspace_id, lifecycle_status)",
    "CREATE INDEX IF NOT EXISTS ix_ic_findings_ws_sev ON ic_findings(workspace_id, severity)",
    "CREATE INDEX IF NOT EXISTS ix_ic_findings_asset ON ic_findings(asset_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_occ_finding ON ic_finding_occurrences(finding_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_refs_ws_val ON ic_finding_refs(workspace_id, ref_type, ref_value)",
    "CREATE INDEX IF NOT EXISTS ix_ic_hist_finding ON ic_finding_history(finding_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_ic_evlinks_entity ON ic_evidence_links(workspace_id, entity_kind, entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_rel_src ON ic_relationships(workspace_id, source_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_rel_tgt ON ic_relationships(workspace_id, target_id)",
    "CREATE INDEX IF NOT EXISTS ix_ic_events_status ON ic_events(status, next_attempt_at)",
    "CREATE INDEX IF NOT EXISTS ix_ic_events_type ON ic_events(workspace_id, event_type, occurred_at)",
    "CREATE INDEX IF NOT EXISTS ix_ic_batches_ws ON ic_batches(workspace_id, started_at)",
    "CREATE INDEX IF NOT EXISTS ix_ic_srcrec_batch ON ic_source_records(batch_id)",
]

ASSET_TYPES = ("domain", "subdomain", "ip_address", "hostname", "url", "web_application", "api_service", "api_endpoint",
               "server", "virtual_machine", "container", "container_image", "kubernetes_resource", "cloud_resource", "repository",
               "source_file", "software_package", "binary_artifact", "mobile_application", "certificate", "database",
               "network_service", "identity", "service_account", "secret_metadata", "business_application",
               # Phase 2 (identity intelligence): principals other than users, and the policy/tenant objects they hang off
               "group", "role", "policy", "tenant")
IDENTITY_TYPES = frozenset({"identity", "service_account", "group", "role"})   # asset types that count as the 'identity' kind for edge validation
ASSET_LIFECYCLE = ("discovered", "active", "inactive", "unreachable", "retired", "unknown")
VERIFICATION = ("unverified", "confirmed", "failed_verification")

# ---- relationship-type registry (versioned; arbitrary edge semantics are rejected) --------------------------
REGISTRY_VERSION = 2          # v2 adds the Phase 2 identity edge types (additive; v1 types unchanged)
REL_STATUSES = ("verified", "observed", "inferred", "simulated", "unverified", "rejected")
_A = "asset"
_REG: List[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]]] = [
    ("HOSTS", "Source runs/provides the target (host hosts service, application hosts endpoint)", (_A,), (_A,)),
    ("CONNECTS_TO", "Source initiates connections to target", (_A,), (_A,)),
    ("DEPENDS_ON", "Source requires target to function", (_A,), (_A,)),
    ("BELONGS_TO", "Source is part of / scoped under target", (_A, "identity"), (_A,)),
    ("MEMBER_OF", "Identity is a member of a group/role identity", ("identity",), ("identity",)),
    ("HAS_ROLE", "Identity holds a role (a role grant, not an effective-privilege claim)", ("identity",), ("identity",)),
    ("ASSIGNED_ROLE", "Role assignment recorded by the identity provider", ("identity",), ("identity",)),
    ("RUNS_AS", "Workload/asset runs under the identity", (_A,), ("identity",)),
    ("OWNS", "Source owns target", ("identity",), (_A,)),
    ("AUTHENTICATES_TO", "Identity authenticates to the asset", ("identity",), (_A,)),
    ("HAS_ACCESS_TO", "Identity has access to the asset (as recorded by the source; NOT effective-privilege analysis)", ("identity",), (_A,)),
    ("MANAGED_BY", "Source is managed by target", (_A, "identity"), ("identity",)),
    ("CONTAINS", "Source contains target (cluster contains workload, repo contains file)", (_A,), (_A,)),
    ("EXPOSES", "Source exposes target to a network", (_A,), (_A,)),
    ("AFFECTED_BY", "Asset is affected by finding", (_A,), ("finding",)),
    ("REFERENCES", "Source references target", (_A, "finding"), (_A, "finding")),
    ("COMMUNICATES_WITH", "Observed traffic between source and target", (_A,), (_A,)),
    ("DEPLOYED_ON", "Source is deployed on target", (_A,), (_A,)),
    ("RESOLVES_TO", "DNS name resolves to an address (added to the brief's list: needed for subdomain->IP evidence)", (_A,), (_A,)),
    # ---- Phase 2 identity edges. Each is a statement about CONFIGURATION, never about successful use.
    ("CAN_ASSUME_ROLE", "Principal is permitted by BOTH the role's trust policy and its own authorisation to assume the role (configuration reachability)", ("identity",), ("identity",)),
    ("CAN_IMPERSONATE", "Principal can obtain the target identity's credentials or act as it (e.g. create an access key for it)", ("identity",), ("identity",)),
    ("TRUSTS", "Source identity/tenant trusts the target principal in its trust policy", ("identity", _A), ("identity", _A)),
    ("GRANTS_PERMISSION", "Source (policy/role) grants a permission on the target resource", ("identity", _A), (_A, "identity")),
    ("INHERITS_PERMISSION", "Source inherits the permissions of the target (group nesting, role aggregation)", ("identity",), ("identity",)),
    ("MANAGES", "Source administers the target (directory/administrative scope)", ("identity",), ("identity", _A)),
    ("CAN_MODIFY", "Principal holds a permission that lets it change the target's permissions or definition (escalation primitive)", ("identity",), ("identity", _A)),
    ("DELEGATES_TO", "Source delegates authority to the target", ("identity",), ("identity", _A)),
    ("BOUND_TO", "Role/policy is bound to the target subject (RoleBinding subject, attached policy, IAM binding member incl. public principals)", ("identity", _A), ("identity", _A)),
]
RELATIONSHIP_TYPES: Dict[str, Tuple[str, FrozenSet[str], FrozenSet[str]]] = {t: (d, frozenset(s), frozenset(g)) for t, d, s, g in _REG}

# Documented confidence policy (policy version 1). Confidence is a property of HOW a relationship was established.
CONFIDENCE_POLICY_VERSION = 1
CONFIDENCE_BY_STATUS = {"verified": 1.0, "observed": 0.8, "inferred": 0.5, "unverified": 0.3, "simulated": 0.0, "rejected": 0.0}

# ---- finding lifecycle ----------------------------------------------------------------------------------------
FINDING_STATUSES = ("new", "triaged", "confirmed", "false_positive", "accepted_risk", "remediation_planned", "remediated",
                    "retest_pending", "closed", "reopened")
TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "new": frozenset({"triaged", "confirmed", "false_positive", "accepted_risk"}),
    "triaged": frozenset({"confirmed", "false_positive", "accepted_risk", "remediation_planned"}),
    "confirmed": frozenset({"remediation_planned", "accepted_risk", "false_positive"}),
    "remediation_planned": frozenset({"remediated", "accepted_risk"}),
    "remediated": frozenset({"retest_pending", "closed"}),
    "retest_pending": frozenset({"closed", "reopened"}),
    "closed": frozenset({"reopened"}),
    "false_positive": frozenset({"reopened"}),
    "accepted_risk": frozenset({"reopened", "remediation_planned"}),
    "reopened": frozenset({"triaged", "confirmed", "false_positive", "accepted_risk", "remediation_planned"}),
}
COMMENT_REQUIRED = frozenset({"false_positive", "accepted_risk"})       # a justification is mandatory
RESOLVED_STATES = frozenset({"remediated", "retest_pending", "closed"})  # re-observation of these reopens the finding

# Mapping from the platform's existing finding-status vocabulary (siorf/api/routers/findings.py) to the canonical one.
LEGACY_STATUS_MAP = {"open": "new", "in-progress": "remediation_planned", "triaged": "triaged", "accepted-risk": "accepted_risk",
                     "false-positive": "false_positive", "fixed": "remediated", "retest-needed": "retest_pending", "verified": "closed"}
