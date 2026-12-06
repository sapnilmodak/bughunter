"""SaaS threat modeling service driven by SaaS intake profiles."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.api.services.saas_intake_service import SaaSIntakeService, ensure_column
from siorf.storage.cve_template_repository import CveTemplateRepository
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.threat_intel import (
    correlate_tech_stack_cves,
    estimate_annualized_loss_exposure,
    extract_capability_tags,
    extract_context_tags,
    get_technique_catalog,
    has_high_severity_match,
)


STRIDE_CATEGORIES = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)


class SaaSThreatModelService:
    """Create and persist generated threat models for SaaS engagements.

    ``scope`` (a ``TenantScope``) limits reads and writes to one tenant workspace; the HTTP
    router always passes it. ``None`` is for trusted internal callers only.
    """

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self._tenant_column_ready = False

    async def _ensure_table_exists(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and self.db._conn is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and self.db._pool is None:
                    await self.db.connect()
            except Exception:
                pass
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS saas_threat_models (
                model_id TEXT PRIMARY KEY,
                intake_id TEXT NOT NULL,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                methodology TEXT NOT NULL,
                dfd TEXT NOT NULL,
                trust_boundaries TEXT NOT NULL,
                stride_threats TEXT NOT NULL,
                pasta_stages TEXT NOT NULL,
                mitre_mappings TEXT NOT NULL,
                risk_register TEXT NOT NULL,
                abuse_cases TEXT NOT NULL DEFAULT '[]',
                control_matrix TEXT NOT NULL DEFAULT '[]',
                validation_backlog TEXT NOT NULL DEFAULT '[]',
                previous_model_id TEXT,
                version INTEGER NOT NULL DEFAULT 1,
                generation_context TEXT NOT NULL DEFAULT '{}',
                cve_correlation TEXT NOT NULL DEFAULT '[]',
                assumptions TEXT NOT NULL,
                created_by TEXT,
                updated_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_saas_threat_models_intake ON saas_threat_models(intake_id)")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_saas_threat_models_updated ON saas_threat_models(updated_at)")
        for column, definition in {
            "abuse_cases": "TEXT NOT NULL DEFAULT '[]'",
            "control_matrix": "TEXT NOT NULL DEFAULT '[]'",
            "validation_backlog": "TEXT NOT NULL DEFAULT '[]'",
            "previous_model_id": "TEXT",
            "version": "INTEGER NOT NULL DEFAULT 1",
            "generation_context": "TEXT NOT NULL DEFAULT '{}'",
            "cve_correlation": "TEXT NOT NULL DEFAULT '[]'",
        }.items():
            try:
                await self.db.execute(f"ALTER TABLE saas_threat_models ADD COLUMN {column} {definition}")
            except Exception:
                pass
        if not self._tenant_column_ready:
            await ensure_column(self.db, "saas_threat_models", "tenant_workspace_id")
            await self.db.execute(
                "CREATE INDEX IF NOT EXISTS ix_saas_threat_models_tenant ON saas_threat_models(tenant_workspace_id)"
            )
            self._tenant_column_ready = True

    def _node(self, node_id: str, label: str, kind: str, zone: str, criticality: str = "medium", capability_tags: Optional[List[str]] = None) -> Dict[str, Any]:
        return {"id": node_id, "label": label, "kind": kind, "zone": zone, "criticality": criticality, "capability_tags": capability_tags or []}

    def _edge(self, source: str, target: str, label: str, protocol: str, boundary: str) -> Dict[str, Any]:
        return {"source": source, "target": target, "label": label, "protocol": protocol, "boundary": boundary}

    def _build_dfd(self, intake: Dict[str, Any], observed: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if observed and observed.get("available") and observed.get("nodes"):
            return {
                "nodes": observed["nodes"],
                "edges": observed["edges"],
                "canonical_flow": ["browser", "edge", "api", "db"],
                "source": "evidence",
            }
        nodes = [
            self._node("browser", "Browser / mobile client", "client", "public", "medium"),
            self._node("frontend", "SaaS frontend", "frontend", "edge", "medium"),
            self._node("api", "Application API", "api", "application", "high"),
            self._node("auth", "Identity provider / SSO", "identity", "identity", "high"),
            self._node("db", "Application database", "database", "data", "critical"),
            self._node("webhooks", "Webhook receivers", "integration", "integration", "high"),
        ]
        for index, integration in enumerate(intake.get("third_party_integrations") or [], start=1):
            nodes.append(
                self._node(
                    f"integration-{index}",
                    integration.get("name") or f"Integration {index}",
                    "third_party",
                    "third_party",
                    "high",
                )
            )
        for index, tenant in enumerate(intake.get("tenants") or [], start=1):
            nodes.append(self._node(f"tenant-{index}", tenant.get("name") or f"Tenant {index}", "tenant", "tenant", "high"))

        stack = intake.get("tech_stack") or {}
        component_groups = (("messaging", "message_queue", "integration", "high"), ("storage", "object_storage", "data", "critical"), ("ci_cd_tools", "ci_cd_pipeline", "engineering", "high"))
        for field, kind, zone, criticality in component_groups:
            for index, name in enumerate(stack.get(field) or [], start=1):
                node_id = f"{kind}-{index}"
                nodes.append(self._node(node_id, str(name).replace("_", " ").title(), kind, zone, criticality, [str(name)]))

        edges = [
            self._edge("browser", "frontend", "user navigation and session cookies", "HTTPS", "auth boundary"),
            self._edge("frontend", "api", "API calls and bearer/cookie auth", "HTTPS/JSON", "auth boundary"),
            self._edge("api", "auth", "login, token validation, SSO assertions", "OIDC/SAML/OAuth2", "identity boundary"),
            self._edge("api", "db", "tenant-scoped reads and writes", "SQL/ORM", "tenant boundary"),
            self._edge("api", "webhooks", "event delivery and callbacks", "HTTPS", "webhook boundary"),
        ]
        for index, _integration in enumerate(intake.get("third_party_integrations") or [], start=1):
            edges.append(self._edge("api", f"integration-{index}", "integration API call", "HTTPS", "third-party boundary"))
        for index, _tenant in enumerate(intake.get("tenants") or [], start=1):
            edges.append(self._edge("api", f"tenant-{index}", "tenant context and authorization decisions", "internal", "tenant boundary"))
        for node in nodes:
            if node["kind"] in {"message_queue", "object_storage", "ci_cd_pipeline"}:
                edges.append(self._edge("api" if node["kind"] != "ci_cd_pipeline" else "frontend", node["id"], f"{node['kind'].replace('_', ' ')} integration", "HTTPS/internal", "platform boundary"))

        return {
            "nodes": nodes,
            "edges": edges,
            "canonical_flow": ["browser", "frontend", "api", "db", "third_party_integrations"],
            "source": "template",
        }

    def _build_boundaries(self, intake: Dict[str, Any]) -> List[Dict[str, Any]]:
        defaults = [
            {
                "name": "tenant boundary",
                "source": "api",
                "destination": "db",
                "controls": "tenant_id scoping, ownership checks, role matrix replay, audit trail",
            },
            {
                "name": "admin boundary",
                "source": "privileged users",
                "destination": "admin APIs",
                "controls": "RBAC, step-up MFA, privileged action logs, separation of duties",
            },
            {
                "name": "auth boundary",
                "source": "browser/frontend",
                "destination": "api/auth provider",
                "controls": "secure cookies, CSRF defenses, OAuth state/nonce/PKCE, SAML signature validation",
            },
            {
                "name": "webhook boundary",
                "source": "third parties",
                "destination": "webhook receivers",
                "controls": "signature verification, replay window, event idempotency, source allow-list",
            },
        ]
        return defaults + list(intake.get("trust_boundaries") or [])

    def _threat(self, category: str, asset: str, boundary: str, scenario: str, impact: str, controls: List[str]) -> Dict[str, Any]:
        return {
            "id": f"TM-{uuid.uuid4().hex[:8]}",
            "stride": category,
            "asset": asset,
            "boundary": boundary,
            "scenario": scenario,
            "business_impact": impact,
            "required_controls": controls,
            "mitre_techniques": [],
            "status": "candidate",
        }

    async def _build_stride_threats(self, intake: Dict[str, Any], boundaries: List[Dict[str, Any]], dfd: Dict[str, Any], capability_tags: set[str]) -> List[Dict[str, Any]]:
        auth_methods = intake.get("auth_methods") or {}
        roles = ", ".join(role.get("name", "role") for role in intake.get("tenant_roles") or []) or "tenant roles"
        data_assets = ", ".join(asset.get("name", "data") for asset in intake.get("data_assets") or []) or "tenant data"
        threats = [
            self._threat(
                "Spoofing",
                "identity/session",
                "auth boundary",
                "Attacker reuses or forges a session, OAuth/OIDC token, SAML assertion, magic link, or weak MFA state.",
                "Account takeover, tenant impersonation, unauthorized access to paid or privileged features.",
                ["state/nonce/PKCE validation", "MFA enforcement", "secure session rotation", "issuer/audience validation"],
            ),
            self._threat(
                "Tampering",
                "API requests",
                "tenant boundary",
                "User modifies object ids, tenant ids, role fields, pricing fields, or webhook payloads before API processing.",
                "Cross-tenant data modification, billing manipulation, policy bypass.",
                ["server-side ownership checks", "schema allow-lists", "webhook signatures", "immutable billing events"],
            ),
            self._threat(
                "Repudiation",
                "audit trail",
                "admin boundary",
                f"Privileged action by {roles} is not tied to immutable actor/session/request evidence.",
                "Disputes cannot be investigated; insider abuse and destructive changes are hard to prove.",
                ["append-only audit logs", "request ids", "admin action reason capture", "SIEM export"],
            ),
            self._threat(
                "Information Disclosure",
                data_assets,
                "tenant boundary",
                "API, exports, search, logs, or integrations return data across tenants or beyond the caller role.",
                "Customer data exposure, regulatory impact, breach notification risk.",
                ["field-level authorization", "tenant-scoped queries", "export review", "log redaction"],
            ),
            self._threat(
                "Denial of Service",
                "API and auth endpoints",
                "public/auth boundary",
                "High-cost queries, login flows, file uploads, or webhook retries exhaust app capacity.",
                "Service outage, auth lockout, incident response cost.",
                ["rate limits", "cost budgets", "async queue isolation", "circuit breakers"],
            ),
            self._threat(
                "Elevation of Privilege",
                "role matrix",
                "admin boundary",
                "Lower-privileged users reach admin/support/billing APIs or abuse invites/account linking to gain privileges.",
                "Workspace takeover, unauthorized admin actions, billing or data access escalation.",
                ["deny-by-default RBAC", "role diff testing", "invite constraints", "step-up authorization"],
            ),
        ]
        if auth_methods.get("oauth2") or auth_methods.get("oidc") or auth_methods.get("saml_sso"):
            threats.append(
                self._threat(
                    "Spoofing",
                    "SSO federation",
                    "identity boundary",
                    "Misbound redirect URI, weak account linking, reusable state/nonce, or unsigned SAML response maps an attacker identity to a victim tenant.",
                    "Federated account takeover across enterprise tenants.",
                    ["strict redirect allow-list", "state/nonce one-time use", "SAML signature enforcement", "tenant-bound account linking"],
                )
            )
        catalog = get_technique_catalog()
        for threat in threats:
            contexts = extract_context_tags(threat, dfd)
            threat["context_tags"] = sorted(contexts)
            # select() may run local ONNX embedding inference (semantic_match.py) -
            # offload to a worker thread so it never blocks the FastAPI event loop.
            threat["mitre_techniques"] = await asyncio.to_thread(
                catalog.select,
                capability_tags,
                stride_category=threat["stride"],
                context_tags=contexts,
                query_text=threat["scenario"],
            )
        return threats

    def _find_attack_paths(self, dfd: Dict[str, Any]) -> List[Dict[str, Any]]:
        nodes = {node["id"]: node for node in dfd.get("nodes", [])}
        adjacency: Dict[str, List[str]] = {}
        for edge in dfd.get("edges", []): adjacency.setdefault(edge["source"], []).append(edge["target"])
        targets = {node_id for node_id, node in nodes.items() if node.get("criticality") in {"high", "critical"}}
        paths = []
        for source, node in nodes.items():
            if node.get("zone") not in {"public", "edge"}: continue
            queue = [(source, [source])]
            while queue and len(paths) < 20:
                current, path = queue.pop(0)
                if current in targets and len(path) > 1:
                    paths.append({"source_node_id": source, "target_node_id": current, "node_path": path, "risk_reason": f"Public path reaches {nodes[current]['label']}"})
                    continue
                for target in adjacency.get(current, []):
                    if target not in path: queue.append((target, path + [target]))
        return paths

    # --- Per-element STRIDE (evidence-driven) ----------------------------------
    # Classic STRIDE-per-element: which categories apply to each DFD element type.
    _ELEMENT_STRIDE = {
        "external_entity": ("Spoofing", "Repudiation"),
        "process": ("Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"),
        "data_store": ("Tampering", "Repudiation", "Information Disclosure", "Denial of Service"),
    }

    @staticmethod
    def _element_type(kind: str) -> str:
        if kind in {"client"}:
            return "external_entity"
        if kind in {"database"}:
            return "data_store"
        return "process"  # frontend, api, service, host, endpoint, integration, tenant, ...

    # (element_type, STRIDE) -> (scenario template, business impact, controls)
    _ELEMENT_TEMPLATES: Dict[tuple, tuple] = {
        ("external_entity", "Spoofing"): ("A caller impersonates a legitimate user or client of {label} using stolen sessions, tokens, or weak MFA.", "Account takeover and unauthorized access from the client edge.", ["MFA enforcement", "session rotation", "token binding"]),
        ("external_entity", "Repudiation"): ("Actions driven from {label} cannot be tied back to an authenticated identity.", "Disputed or deniable actions; weak forensics.", ["request ids", "actor-bound audit logs"]),
        ("process", "Spoofing"): ("An attacker forges identity or service-to-service trust at {label}.", "Impersonation of users or internal services.", ["mutual auth", "issuer/audience validation", "service identity"]),
        ("process", "Tampering"): ("Request fields, identifiers, or payloads reaching {label} are modified to bypass logic.", "Cross-tenant modification, logic/billing bypass.", ["server-side ownership checks", "schema allow-lists", "input validation"]),
        ("process", "Repudiation"): ("{label} does not record immutable evidence of privileged or state-changing actions.", "Insider abuse and destructive changes are hard to prove.", ["append-only audit", "request ids", "reason capture"]),
        ("process", "Information Disclosure"): ("{label} returns data across tenants or beyond the caller's role via APIs, exports, search, or logs.", "Customer data exposure and regulatory impact.", ["field-level authorization", "tenant-scoped queries", "log redaction"]),
        ("process", "Denial of Service"): ("High-cost or unauthenticated paths on {label} exhaust capacity.", "Service outage, auth lockout, incident cost.", ["rate limits", "cost budgets", "circuit breakers"]),
        ("process", "Elevation of Privilege"): ("A lower-privileged caller reaches privileged functions of {label} or abuses role/invite flows.", "Workspace takeover, unauthorized admin/billing actions.", ["deny-by-default RBAC", "function-level authorization", "step-up auth"]),
        ("data_store", "Tampering"): ("Data in {label} is modified without authorization or integrity checks.", "Corruption or unauthorized change of tenant data.", ["least-privilege DB roles", "integrity constraints", "change audit"]),
        ("data_store", "Repudiation"): ("Writes to {label} are not traceable to an actor.", "Data changes cannot be attributed in disputes.", ["write audit trail", "immutable change log"]),
        ("data_store", "Information Disclosure"): ("{label} exposes tenant data through broad queries, backups, or weak isolation.", "Cross-tenant data breach.", ["tenant isolation", "encryption at rest", "backup access control"]),
        ("data_store", "Denial of Service"): ("Expensive queries or storage exhaustion degrade {label}.", "Data-tier outage affecting all tenants.", ["query cost limits", "connection pooling", "storage quotas"]),
    }

    async def _build_element_stride(self, dfd: Dict[str, Any], capability_tags: set[str], max_threats: int = 24) -> List[Dict[str, Any]]:
        """Apply STRIDE to each discovered DFD element, grounded in the real node.

        Nodes carrying ``evidence: True`` (from recon) and the anchor api/db are
        ranked by criticality; the highest-risk elements get concrete per-element
        threats until ``max_threats`` is reached.
        """
        crit_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
        candidates = [
            n for n in dfd.get("nodes", [])
            if n.get("evidence") or n.get("id") in {"api", "db"}
        ]
        candidates.sort(key=lambda n: crit_rank.get(str(n.get("criticality")), 0), reverse=True)

        threats: List[Dict[str, Any]] = []
        for node in candidates:
            if len(threats) >= max_threats:
                break
            etype = self._element_type(str(node.get("kind")))
            boundary = self._node_boundary(node)
            for category in self._ELEMENT_STRIDE.get(etype, ()):  # type: ignore[arg-type]
                if len(threats) >= max_threats:
                    break
                template = self._ELEMENT_TEMPLATES.get((etype, category))
                if not template:
                    continue
                scenario, impact, controls = template
                threat = self._threat(
                    category,
                    f"{node.get('label')} ({node.get('kind')})",
                    boundary,
                    scenario.format(label=node.get("label")),
                    impact,
                    list(controls),
                )
                threat["element_id"] = node.get("id")
                threat["element_kind"] = node.get("kind")
                threat["level"] = "element"
                threats.append(threat)

        catalog = get_technique_catalog()
        for threat in threats:
            contexts = extract_context_tags(threat, dfd)
            threat["context_tags"] = sorted(contexts)
            threat["mitre_techniques"] = await asyncio.to_thread(
                catalog.select,
                capability_tags,
                stride_category=threat["stride"],
                context_tags=contexts,
                query_text=threat["scenario"],
            )
        return threats

    @staticmethod
    def _node_boundary(node: Dict[str, Any]) -> str:
        zone = str(node.get("zone") or "")
        return {
            "public": "public/auth boundary",
            "edge": "auth boundary",
            "application": "auth boundary",
            "data": "tenant boundary",
            "network": "platform boundary",
            "identity": "identity boundary",
        }.get(zone, "application boundary")

    @staticmethod
    def _attack_groups_for(threats: List[Dict[str, Any]], limit: int = 6) -> List[str]:
        """ATT&CK groups (from the synced group catalog) whose techniques overlap
        this model's mapped techniques - a real adversary-emulation reference for
        PASTA attack modeling. Empty when nothing has been synced yet."""
        model_tids = {
            str(t.get("technique_id") or t.get("id") or "").upper()
            for threat in threats for t in (threat.get("mitre_techniques") or [])
        }
        model_tids.discard("")
        if not model_tids:
            return []
        try:
            from siorf.purple_team.group_scenarios import load_group_catalog
            catalog = load_group_catalog()
        except Exception:  # noqa: BLE001
            return []
        scored: List[tuple] = []
        for group in catalog:
            gtids = {str(t.get("technique_id") or "").upper() for t in (group.get("techniques") or [])}
            overlap = len(model_tids & gtids)
            if overlap:
                scored.append((overlap, f"{group.get('name') or group.get('group_id')} ({overlap} technique(s))"))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [label for _, label in scored[:limit]]

    def _build_pasta(self, intake: Dict[str, Any], threats: List[Dict[str, Any]], dfd: Dict[str, Any], capability_tags: set[str]) -> List[Dict[str, Any]]:
        crown_jewels = [asset.get("name") for asset in intake.get("data_assets") or [] if asset.get("name")] or ["tenant data"]
        classifications = [str(asset.get("classification") or "").lower() for asset in intake.get("data_assets") or []]
        objectives = ["protect tenant isolation", "protect authentication", "preserve auditability"] + (["protect regulated/restricted data"] if any(x in {"restricted", "regulated", "confidential"} for x in classifications) else [])
        vulnerability_map = {"graphql": "GraphQL introspection, depth and authorization abuse", "kubernetes": "Kubernetes RBAC and workload identity abuse", "webhook": "Webhook signature/replay abuse", "ci_cd": "CI/CD secret and build-integrity exposure", "object_storage": "Object-storage access policy exposure"}
        vulnerabilities = [value for key, value in vulnerability_map.items() if key in capability_tags] or ["auth misconfiguration", "BOLA/IDOR", "role bypass"]
        paths = self._find_attack_paths(dfd)
        return [
            {"stage": 1, "name": "Business objectives", "output": objectives},
            {"stage": 2, "name": "Technical scope", "output": intake.get("domains", []) + intake.get("api_endpoints", []) + sorted(capability_tags)},
            {"stage": 3, "name": "Application decomposition", "output": [node["label"] for node in dfd.get("nodes", [])]},
            {"stage": 4, "name": "Threat analysis", "output": sorted({threat["stride"] for threat in threats})},
            {"stage": 5, "name": "Vulnerability analysis", "output": vulnerabilities},
            {"stage": 6, "name": "Attack modeling", "output": (
                [" → ".join(path["node_path"]) for path in paths]
                + [f"ATT&CK group emulation: {g}" for g in self._attack_groups_for(threats)]
            ) or ["No public-to-critical path inferred from current DFD"]},
            {"stage": 7, "name": "Risk and impact", "output": crown_jewels},
        ]

    def _calculate_risk(self, threat: Dict[str, Any], intake: Dict[str, Any], dfd: Dict[str, Any], cve_matches: List[Dict[str, Any]]) -> Dict[str, Any]:
        likelihood, impact, drivers = 1, 1, []
        boundary = threat.get("boundary", "").lower()
        externally_reachable = any(token in boundary for token in ("auth", "public", "webhook", "third-party"))
        if externally_reachable: likelihood += 1; drivers.append("externally reachable trust boundary")
        mfa_enforced = bool((intake.get("auth_methods") or {}).get("mfa"))
        if not mfa_enforced and threat["stride"] in {"Spoofing", "Elevation of Privilege"}: likelihood += 1; drivers.append("MFA is not declared")
        multi_tenant = bool(intake.get("tenants"))
        if multi_tenant: likelihood += 1; drivers.append("multi-tenant attack surface")
        if (intake.get("rate_limits") or {}).get("max_requests_per_second", 0) > 0: likelihood -= 1; drivers.append("rate limits mitigate likelihood")
        manual_gate = bool((intake.get("approval_gates") or {}).get("manual_poc_required"))
        if manual_gate: likelihood -= 1; drivers.append("manual approval gate mitigates validation exposure")
        has_cve = has_high_severity_match(cve_matches)
        if has_cve: likelihood += 1; drivers.append(f"{len(cve_matches)} known CVE(s) correlated to declared stack components")
        assets = intake.get("data_assets") or []
        classifications = [str(asset.get("classification", "")).lower() for asset in assets]
        sensitive = any(c in {"restricted", "regulated", "confidential", "highly_sensitive"} for c in classifications)
        if sensitive: impact += 2; drivers.append("sensitive data assets")
        if threat["stride"] in {"Information Disclosure", "Elevation of Privilege", "Tampering"}: impact += 1
        if any(node.get("criticality") == "critical" for node in dfd.get("nodes", [])): impact += 1; drivers.append("critical architecture component")
        likelihood, impact = max(1, min(5, likelihood)), max(1, min(5, impact))
        score = likelihood * impact
        classification = next((c for c in classifications if c), "internal")
        financial_exposure = estimate_annualized_loss_exposure(
            stride_category=threat["stride"],
            data_classification=classification,
            externally_reachable=externally_reachable,
            mfa_enforced=mfa_enforced,
            multi_tenant=multi_tenant,
            manual_approval_gate=manual_gate,
            has_corroborating_cve=has_cve,
        )
        return {
            "likelihood": likelihood,
            "impact": impact,
            "score": score,
            "severity": "critical" if score >= 15 else "high" if score >= 10 else "medium" if score >= 5 else "low",
            "rationale": "; ".join(drivers) or "Baseline architectural risk",
            "financial_exposure": financial_exposure,
        }

    def _build_risk_register(self, threats: List[Dict[str, Any]], intake: Dict[str, Any], dfd: Dict[str, Any], cve_matches: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [
            {
                "risk_id": threat["id"].replace("TM", "RISK"),
                "title": f"{threat['stride']} across {threat['boundary']}",
                **self._calculate_risk(threat, intake, dfd, cve_matches),
                "status": "needs-validation",
                "linked_threat_id": threat["id"],
                "validation": "Convert to authenticated tests and require evidence before reporting.",
            }
            for threat in threats
        ]

    def _build_abuse_cases(self, intake: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [
            {
                "id": "ABUSE-TENANT-001",
                "title": "Cross-tenant object access",
                "actor": "authenticated low-privilege user",
                "path": "modify tenant/object identifiers in API requests",
                "target_assets": [asset.get("name") for asset in intake.get("data_assets") or [] if asset.get("name")],
                "must_validate": ["BOLA/IDOR", "list/export/search leakage", "audit visibility"],
            },
            {
                "id": "ABUSE-AUTH-001",
                "title": "Federated account takeover",
                "actor": "external attacker with controlled IdP or OAuth client",
                "path": "abuse redirect URI, state/nonce, SAML signature, or account linking",
                "target_assets": ["identity", "session", "tenant membership"],
                "must_validate": ["OAuth state/nonce", "PKCE", "issuer/audience", "SAML signature wrapping"],
            },
            {
                "id": "ABUSE-ADMIN-001",
                "title": "Privilege escalation through role or invite workflow",
                "actor": "member or manager role",
                "path": "call admin APIs, alter role fields, replay invite/change-owner flows",
                "target_assets": ["workspace ownership", "billing", "admin settings"],
                "must_validate": ["function-level authorization", "role matrix diff", "invite constraints"],
            },
            {
                "id": "ABUSE-WEBHOOK-001",
                "title": "Webhook spoofing or replay",
                "actor": "external attacker",
                "path": "send unsigned, stale, reordered, or duplicate webhook events",
                "target_assets": ["billing state", "integration state", "audit stream"],
                "must_validate": ["signature verification", "timestamp window", "idempotency", "source allow-list"],
            },
        ]

    def _build_control_matrix(self, threats: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        controls: Dict[str, Dict[str, Any]] = {}
        for threat in threats:
            for control in threat["required_controls"]:
                item = controls.setdefault(
                    control,
                    {
                        "control": control,
                        "covers_stride": [],
                        "threat_ids": [],
                        "evidence_required": ["request_response", "manual_reproduction_steps"],
                    },
                )
                if threat["stride"] not in item["covers_stride"]:
                    item["covers_stride"].append(threat["stride"])
                item["threat_ids"].append(threat["id"])
        return sorted(controls.values(), key=lambda item: item["control"])

    def _build_validation_backlog(self, threats: List[Dict[str, Any]], abuse_cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        backlog = []
        for threat in threats:
            backlog.append(
                {
                    "id": threat["id"].replace("TM", "VAL"),
                    "title": f"Validate {threat['stride']} on {threat['boundary']}",
                    "source": "STRIDE",
                    "linked_id": threat["id"],
                    "test_type": "authenticated-safe-validation",
                    "automation_ready": threat["stride"] != "Repudiation",
                    "manual_gate": True,
                    "evidence": ["request_response", "role_context", "impact_note"],
                }
            )
        for abuse in abuse_cases:
            backlog.append(
                {
                    "id": abuse["id"].replace("ABUSE", "VAL"),
                    "title": f"Exercise abuse case: {abuse['title']}",
                    "source": "abuse-case",
                    "linked_id": abuse["id"],
                    "test_type": "manual-plus-automated-replay",
                    "automation_ready": True,
                    "manual_gate": True,
                    "evidence": ["request_response", "screenshots", "role_matrix"],
                }
            )
        return backlog

    async def _merge_version_matches(
        self, repo: Any, product_matches: List[Dict[str, Any]], version_map: Dict[str, List[str]]
    ) -> List[Dict[str, Any]]:
        """Add true CPE version-range matches for detected (product, version) pairs.

        Uses the CVE CPE index (find_candidates_by_product) + the shared
        version_matcher, so a CVE is version-confirmed only when the detected
        version actually falls in an affected range - not just a product-name hit.
        """
        from siorf.intel.version_matcher import match_product_version

        by_id: Dict[str, Dict[str, Any]] = {}
        for match in product_matches:
            comp = str(match.get("matched_component") or "").lower()
            detected = version_map.get(comp) or next((v for k, v in version_map.items() if k and (k in comp or comp in k)), [])
            if detected:
                match["detected_versions"] = detected
                match["version_grounded"] = True
            if match.get("cve_id"):
                by_id[match["cve_id"]] = match

        for product, versions in version_map.items():
            try:
                candidates = await repo.find_candidates_by_product(product)
            except Exception:  # noqa: BLE001
                continue
            for version in versions:
                for cand in candidates:
                    record = {"cve_id": cand.get("cve_id"), "description": "", **(cand.get("raw_ranges") or {})}
                    verdict = match_product_version(product, version, record)
                    if not verdict.get("matched") or verdict.get("match_type") != "exact_version_in_range":
                        continue
                    cid = cand.get("cve_id")
                    existing = by_id.get(cid)
                    if existing:
                        existing.update({
                            "version_confirmed": True,
                            "match_type": verdict["match_type"],
                            "matched_range": verdict.get("matched_range"),
                            "detected_versions": sorted(set((existing.get("detected_versions") or []) + [version])),
                        })
                    else:
                        by_id[cid] = {
                            "cve_id": cid,
                            "matched_component": product,
                            "detected_versions": [version],
                            "severity": cand.get("severity"),
                            "version_confirmed": True,
                            "version_grounded": True,
                            "match_type": verdict["match_type"],
                            "matched_range": verdict.get("matched_range"),
                        }
        # Version-confirmed first, then the rest.
        return sorted(by_id.values(), key=lambda m: (not m.get("version_confirmed"), m.get("cve_id") or ""))

    async def _build_model(self, intake: Dict[str, Any], payload: Dict[str, Any], user_id: Optional[str], observed: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        evidence_on = bool(observed and observed.get("available"))
        dfd = self._build_dfd(intake, observed)
        boundaries = self._build_boundaries(intake)
        capability_tags = extract_capability_tags(intake, dfd=dfd)
        if evidence_on:
            capability_tags = set(capability_tags) | {str(c).lower() for c in observed.get("detected_components") or []}
        repo = CveTemplateRepository(self.db)
        cve_matches = await correlate_tech_stack_cves(repo, capability_tags)
        if evidence_on:
            version_map: Dict[str, List[str]] = {}
            for entry in observed.get("detected_versions") or []:
                parts = str(entry).split(" ", 1)
                if len(parts) == 2:
                    version_map.setdefault(parts[0].lower(), []).append(parts[1])
            # True CPE version-range matching against the detected versions.
            cve_matches = await self._merge_version_matches(repo, cve_matches, version_map)
        threats = await self._build_stride_threats(intake, boundaries, dfd, capability_tags)
        for threat in threats:
            threat["level"] = "architecture"
        if evidence_on:
            threats = threats + await self._build_element_stride(dfd, capability_tags)
        abuse_cases = self._build_abuse_cases(intake)
        mitre = [dict(technique, threat_id=threat["id"], stride=threat["stride"]) for threat in threats for technique in threat["mitre_techniques"]]
        now = time.time()
        return {
            "id": payload.get("id") or str(uuid.uuid4()),
            "intake_id": intake["id"],
            "name": payload.get("name") or f"{intake['name']} threat model",
            "status": payload.get("status") or "draft",
            "methodology": {
                "stride": list(STRIDE_CATEGORIES),
                "pasta": "business-impact-driven seven-stage threat modeling",
                "mitre_attack": "enterprise technique mapping for validation planning",
            },
            "dfd": dfd,
            "trust_boundaries": boundaries,
            "stride_threats": threats,
            "pasta_stages": self._build_pasta(intake, threats, dfd, capability_tags),
            "mitre_mappings": mitre,
            "risk_register": self._build_risk_register(threats, intake, dfd, cve_matches),
            "abuse_cases": abuse_cases,
            "control_matrix": self._build_control_matrix(threats),
            "validation_backlog": self._build_validation_backlog(threats, abuse_cases),
            "cve_correlation": cve_matches,
            "assumptions": [
                "Generated from recorded ASM evidence plus the SaaS Intake snapshot."
                if evidence_on else "Generated from the current SaaS Intake snapshot (no ASM evidence found; run recon to make it evidence-driven).",
                "Threats remain candidate risks until validated by scoped authenticated testing.",
                "No destructive validation is implied by this model.",
            ],
            "created_by": user_id,
            "updated_by": user_id,
            "created_at": now,
            "updated_at": now,
            "generation_context": {
                "catalog_version": get_technique_catalog().version,
                "catalog_source": get_technique_catalog().source,
                "capability_tags": sorted(capability_tags),
                "generated_at": now,
                "mode": "evidence" if evidence_on else "template",
                "evidence": {
                    "available": evidence_on,
                    "dfd_source": dfd.get("source"),
                    "sources": (observed or {}).get("sources", []),
                    "root_targets": (observed or {}).get("root_targets", []),
                    "asset_stats": (observed or {}).get("stats", {}),
                    "detected_components": (observed or {}).get("detected_components", []),
                    "detected_versions": (observed or {}).get("detected_versions", []),
                    "reconciliation": (observed or {}).get("reconciliation", {}),
                    "note": (observed or {}).get("error") or ((observed or {}).get("reconciliation", {}) or {}).get("notes", [None])[0] if not evidence_on else None,
                },
            },
        }

    async def generate_from_intake(
        self,
        intake_service: SaaSIntakeService,
        intake_id: str,
        payload: Optional[Dict[str, Any]] = None,
        user_id: Optional[str] = None,
        scope: Any = None,
        use_evidence: bool = False,
        asm_service: Any = None,
        access: Any = None,
        code_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        await self._ensure_table_exists()
        intake = await intake_service.get_profile(intake_id, scope=scope)
        if not intake:
            raise ValueError("SaaS intake profile not found")
        observed = None
        if use_evidence and asm_service is not None:
            from siorf.api.services.saas_evidence_adapter import build_observed_profile, extract_code_evidence
            if code_evidence is None:
                # Source SAST/code-graph routes from this intake's code-audit discovery jobs.
                try:
                    from siorf.api.services.saas_intake_discovery_service import get_saas_intake_discovery_service
                    disc = await get_saas_intake_discovery_service()
                    jobs = await disc.list_jobs_for_intake(intake_id, scope=scope)
                    code_evidence = extract_code_evidence(jobs)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(f"Code evidence sourcing skipped: {exc}")
                    code_evidence = None
            observed = await build_observed_profile(asm_service, intake, access=access, code_evidence=code_evidence)
        model = await self._build_model(intake, payload or {}, user_id, observed=observed)
        # The model copies intake data, so it belongs to whoever owns the intake: one built
        # from a legacy intake stays administrator-only, whatever workspace the admin named.
        tenant = model["tenant_workspace_id"] = intake.get("tenant_workspace_id")
        where, params = ("tenant_workspace_id = ?", (tenant,)) if tenant else ("tenant_workspace_id IS NULL", ())
        previous = await self.db.fetchone(f"SELECT model_id, version FROM saas_threat_models WHERE intake_id = ? AND {where} ORDER BY version DESC, created_at DESC LIMIT 1", (intake_id, *params))
        model["previous_model_id"] = previous.get("model_id") if previous else None
        model["version"] = int(previous.get("version") or 0) + 1 if previous else 1
        await self.db.execute(
            """
            INSERT INTO saas_threat_models (
                model_id, intake_id, name, status, methodology, dfd, trust_boundaries,
                stride_threats, pasta_stages, mitre_mappings, risk_register, assumptions,
                abuse_cases, control_matrix, validation_backlog, previous_model_id, version, generation_context,
                cve_correlation, created_by, updated_by, created_at, updated_at, tenant_workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                model["id"],
                model["intake_id"],
                model["name"],
                model["status"],
                json.dumps(model["methodology"]),
                json.dumps(model["dfd"]),
                json.dumps(model["trust_boundaries"]),
                json.dumps(model["stride_threats"]),
                json.dumps(model["pasta_stages"]),
                json.dumps(model["mitre_mappings"]),
                json.dumps(model["risk_register"]),
                json.dumps(model["assumptions"]),
                json.dumps(model["abuse_cases"]),
                json.dumps(model["control_matrix"]),
                json.dumps(model["validation_backlog"]),
                model["previous_model_id"],
                model["version"],
                json.dumps(model["generation_context"]),
                json.dumps(model["cve_correlation"]),
                user_id,
                user_id,
                model["created_at"],
                model["updated_at"],
                model["tenant_workspace_id"],
            ),
        )
        return model

    async def list_models(self, intake_id: Optional[str] = None, limit: int = 50, offset: int = 0, scope: Any = None) -> List[Dict[str, Any]]:
        await self._ensure_table_exists()
        where, scope_params = scope.sql() if scope else ("1=1", ())
        query = f"SELECT * FROM saas_threat_models WHERE {where}"
        params: List[Any] = list(scope_params)
        if intake_id:
            query += " AND intake_id = ?"
            params.append(intake_id)
        query += " ORDER BY updated_at DESC, created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = await self.db.fetchall(query, tuple(params))
        return [self._decode(row) for row in rows]

    async def get_model(self, model_id: str, scope: Any = None) -> Optional[Dict[str, Any]]:
        """The model, or None when it does not exist or is outside ``scope``."""
        await self._ensure_table_exists()
        row = await self.db.fetchone("SELECT * FROM saas_threat_models WHERE model_id = ?", (model_id,))
        model = self._decode(row) if row else None
        if model and scope and not scope.allows(model["tenant_workspace_id"]):
            return None
        return model

    async def get_history(self, model_id: str, scope: Any = None) -> List[Dict[str, Any]]:
        model = await self.get_model(model_id, scope=scope)
        if not model:
            return []
        where, params = scope.sql() if scope else ("1=1", ())
        rows = await self.db.fetchall(f"SELECT * FROM saas_threat_models WHERE intake_id = ? AND {where} ORDER BY version DESC, created_at DESC", (model["intake_id"], *params))
        return [self._decode(row) for row in rows]

    async def model_freshness(self, model_id: str, asm_service: Any, scope: Any = None, access: Any = None) -> Dict[str, Any]:
        """Is this model stale against the ASM evidence it was built from?

        Compares when the model was generated with the most recent ASM snapshot
        for its root targets. A newer snapshot means recon recorded change the
        model has not absorbed - the living-model signal to regenerate.
        """
        model = await self.get_model(model_id, scope=scope)
        if not model:
            raise ValueError("SaaS threat model not found")
        generated_at = float(model.get("updated_at") or model.get("created_at") or 0)
        roots = ((model.get("generation_context") or {}).get("evidence") or {}).get("root_targets") or []
        latest_change = 0.0
        try:
            targets = roots or [None]
            for target in targets:
                snaps = await asm_service.list_snapshots(root_target=target, limit=1, access=access)
                if snaps:
                    latest_change = max(latest_change, float(snaps[0].get("created_at") or 0))
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Freshness check could not read ASM snapshots: {exc}")
            return {"stale": False, "generated_at": generated_at, "latest_asset_change": None,
                    "root_targets": roots, "reason": "ASM snapshots unavailable"}
        stale = bool(latest_change and latest_change > generated_at)
        return {
            "stale": stale,
            "generated_at": generated_at,
            "latest_asset_change": latest_change or None,
            "root_targets": roots,
            "reason": "New ASM data recorded since this model was generated - regenerate to absorb it." if stale
                      else "Model reflects the latest recorded ASM data.",
        }

    async def refresh_stale_evidence_models(
        self, asm_service: Any, intake_service: "SaaSIntakeService", limit: int = 10
    ) -> List[Dict[str, Any]]:
        """Regenerate evidence-mode models whose ASM data changed since generation.

        The living-model loop: scheduler calls this each tick. Only the latest
        version per intake is considered; a regenerated model becomes fresh, so
        it is not re-run until recon records more change.
        """
        await self._ensure_table_exists()
        rows = await self.db.fetchall(
            "SELECT * FROM saas_threat_models ORDER BY version DESC, created_at DESC LIMIT 500"
        )
        seen_intakes: set = set()
        refreshed: List[Dict[str, Any]] = []
        for row in rows:
            if len(refreshed) >= limit:
                break
            model = self._decode(row)
            if model["intake_id"] in seen_intakes:
                continue  # only the newest version per intake
            seen_intakes.add(model["intake_id"])
            if (model.get("generation_context") or {}).get("mode") != "evidence":
                continue
            try:
                fresh = await self.model_freshness(model["id"], asm_service)
                if not fresh.get("stale"):
                    continue
                tenant = model.get("tenant_workspace_id")
                scope = _scope_for_tenant(tenant)
                new_model = await self.generate_from_intake(
                    intake_service=intake_service, intake_id=model["intake_id"],
                    payload={"name": model["name"], "status": model["status"]},
                    user_id="scheduler", scope=scope, use_evidence=True, asm_service=asm_service,
                )
                refreshed.append({"intake_id": model["intake_id"], "old_model_id": model["id"],
                                  "new_model_id": new_model["id"], "version": new_model["version"]})
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Threat-model refresh failed for {model['id']}: {exc}")
        return refreshed

    _THREAT_STATUSES = {"candidate", "validated", "refuted", "false_positive"}

    async def set_threat_status(self, model_id: str, threat_id: str, status: str,
                                note: Optional[str] = None, actor: Optional[str] = None,
                                scope: Any = None) -> Dict[str, Any]:
        """Record the validation outcome of one threat (and its linked risk).

        This is the tracking half of the validation loop: a human or an engine
        marks a threat validated / refuted / false-positive with an evidence
        note. Live execution against a target is a separate, authorized step.
        """
        status = str(status).strip().lower()
        if status not in self._THREAT_STATUSES:
            raise ValueError(f"status must be one of {sorted(self._THREAT_STATUSES)}")
        model = await self.get_model(model_id, scope=scope)
        if not model:
            raise ValueError("SaaS threat model not found")
        threats = model.get("stride_threats") or []
        target = next((t for t in threats if t.get("id") == threat_id), None)
        if not target:
            raise ValueError("Threat not found in this model")
        stamp = {"status": status, "note": note, "actor": actor, "at": time.time()}
        target["status"] = status
        target["validation"] = stamp
        risks = model.get("risk_register") or []
        for risk in risks:
            if risk.get("linked_threat_id") == threat_id:
                risk["status"] = {"validated": "validated", "refuted": "refuted",
                                  "false_positive": "false-positive", "candidate": "needs-validation"}[status]
                risk["validation_outcome"] = stamp
        summary = {s: sum(1 for t in threats if t.get("status") == s) for s in self._THREAT_STATUSES}
        ctx = model.get("generation_context") or {}
        ctx["validation_summary"] = summary
        now = time.time()
        await self.db.execute(
            "UPDATE saas_threat_models SET stride_threats = ?, risk_register = ?, generation_context = ?, updated_by = ?, updated_at = ? WHERE model_id = ?",
            (json.dumps(threats), json.dumps(risks), json.dumps(ctx), actor, now, model_id),
        )
        model["generation_context"] = ctx
        model["updated_at"] = now
        return model

    async def run_threat_validation(
        self, model_id: str, threat_id: str, authorized_repo: Any,
        http_config: Optional[Dict[str, Any]] = None, actor: Optional[str] = None, scope: Any = None,
    ) -> Dict[str, Any]:
        """Live-validate one threat against its real target (authorized-gated),
        then record the outcome as the threat's status."""
        from siorf.api.services.saas_threat_validation import validate_threat, OUTCOME_TO_STATUS

        model = await self.get_model(model_id, scope=scope)
        if not model:
            raise ValueError("SaaS threat model not found")
        threat = next((t for t in (model.get("stride_threats") or []) if t.get("id") == threat_id), None)
        if not threat:
            raise ValueError("Threat not found in this model")

        result = await validate_threat(model, threat, authorized_repo, http_config)
        new_status = OUTCOME_TO_STATUS.get(result.get("outcome"))
        updated = model
        if new_status:
            note = result.get("reason")
            updated = await self.set_threat_status(model_id, threat_id, new_status, note=note, actor=actor, scope=scope)
        return {"validation": result, "model": updated}

    async def delete_model(self, model_id: str, scope: Any = None) -> bool:
        existing = await self.get_model(model_id, scope=scope)
        if not existing:
            return False
        await self.db.execute("DELETE FROM saas_threat_models WHERE model_id = ?", (model_id,))
        return True

    def _decode_json(self, row: Dict[str, Any], key: str, default: Any) -> Any:
        try:
            return json.loads(row.get(key) or json.dumps(default))
        except json.JSONDecodeError:
            return default

    def _decode(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": row["model_id"],
            "tenant_workspace_id": row.get("tenant_workspace_id"),
            "intake_id": row["intake_id"],
            "name": row["name"],
            "status": row["status"],
            "methodology": self._decode_json(row, "methodology", {}),
            "dfd": self._decode_json(row, "dfd", {"nodes": [], "edges": []}),
            "trust_boundaries": self._decode_json(row, "trust_boundaries", []),
            "stride_threats": self._decode_json(row, "stride_threats", []),
            "pasta_stages": self._decode_json(row, "pasta_stages", []),
            "mitre_mappings": self._decode_json(row, "mitre_mappings", []),
            "risk_register": self._decode_json(row, "risk_register", []),
            "abuse_cases": self._decode_json(row, "abuse_cases", []),
            "control_matrix": self._decode_json(row, "control_matrix", []),
            "validation_backlog": self._decode_json(row, "validation_backlog", []),
            "previous_model_id": row.get("previous_model_id"),
            "version": int(row.get("version") or 1),
            "generation_context": self._decode_json(row, "generation_context", {}),
            "cve_correlation": self._decode_json(row, "cve_correlation", []),
            "assumptions": self._decode_json(row, "assumptions", []),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }


def _scope_for_tenant(tenant: Optional[str]) -> Any:
    """A scope that can read/write exactly one tenant's models (admin for legacy NULL)."""
    from siorf.api.auth.rbac import TenantScope
    if tenant:
        return TenantScope(tenant, False)
    return TenantScope(None, True)


async def execute_due_threat_model_refresh(db: Any, now: Optional[float] = None, limit: int = 10) -> List[Dict[str, Any]]:
    """Scheduler entry point (mirrors realtime_intelligence.execute_due_monitors).

    Regenerates evidence-mode SaaS threat models whose ASM data changed. Read of
    ASM is the only thing that reaches outside this table, and it is read-only.
    """
    from siorf.api.services.asm_service import ASMService
    from siorf.api.services.saas_intake_service import SaaSIntakeService

    service = SaaSThreatModelService(db)
    asm_service = ASMService(db)
    intake_service = SaaSIntakeService(db)
    return await service.refresh_stale_evidence_models(asm_service, intake_service, limit=limit)


_saas_threat_model_service: Optional[SaaSThreatModelService] = None


async def get_saas_threat_model_service() -> SaaSThreatModelService:
    global _saas_threat_model_service
    if _saas_threat_model_service is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _saas_threat_model_service = SaaSThreatModelService(db=db)
    return _saas_threat_model_service
