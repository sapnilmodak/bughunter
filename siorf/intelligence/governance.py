"""Governance: tenancy assignment of unscoped sources, resumable checkpoints, persisted data-quality issues,
saved views, workspace settings and the reversible asset-merge review workflow.

Tenancy policy (decision recorded because the platform's engine tables carry no workspace):
  an UNSCOPED source table (asm_assets, network_discovery_scans, ...; the SAST/SCA/secrets/container/CSPM scan tables carry a
  workspace and are read per row instead) is OWNED BY
  EXACTLY ONE workspace at a time. The assignment is explicit, audited, and a second workspace cannot ingest the same
  table until the owner releases it or an administrator reassigns it with force. This prevents the same raw rows from
  silently appearing in two tenants, and replaces the per-run `assign_unscoped` confirmation.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.intelligence import normalize as nz
from siorf.intelligence import schema_v2 as v2
from siorf.intelligence.errors import IntelligenceError

SETTING_KEYS = {"evidence_retention_days": (int, 1, 36500), "stale_asset_days": (int, 1, 3650), "ai_enabled": (bool, None, None)}
SETTING_DEFAULTS = {"evidence_retention_days": 365, "stale_asset_days": 30, "ai_enabled": False}
MERGE_RULE = ("same-fqdn-different-type", 1, 0.9)   # id, version, confidence
# Workspace-scoped sources that may still hold rows recorded before rows named a workspace. Only a platform
# administrator may give those rows to a workspace; the assignment note carries the mark that one did.
LEGACY_ROW_TABLES = ("findings",)
ADMIN_CLAIM = "[platform-admin claim]"


class GovernanceMixin:
    # ------------------------------------------------------------------ source ownership (tenancy)
    async def source_owner(self, source_table: str) -> Optional[str]:
        r = await self.db.fetchone("SELECT workspace_id FROM ic_source_assignments WHERE source_table=?", (source_table,))
        return r["workspace_id"] if r else None

    async def admin_claimed(self, source_table: str) -> bool:
        r = await self.db.fetchone("SELECT note FROM ic_source_assignments WHERE source_table=?", (source_table,))
        return bool(r) and str(r["note"] or "").startswith(ADMIN_CLAIM)

    async def assign_source(self, ws: str, source_table: str, actor: str, note: Optional[str] = None, force: bool = False,
                            by_admin: bool = False) -> Dict[str, Any]:
        """`by_admin` is decided by the caller from the authenticated user, never from request data."""
        if source_table in LEGACY_ROW_TABLES:
            if not by_admin:
                raise IntelligenceError(f"Only a platform administrator can assign '{source_table}' rows that have no workspace", 403)
            note = f"{ADMIN_CLAIM} {note or ''}".strip()
        await self.ensure_schema()
        if not await self.workspace_exists(ws):
            raise IntelligenceError(f"Workspace '{ws}' does not exist", 404)
        owner = await self.source_owner(source_table)
        if owner and owner != ws and not force:
            raise IntelligenceError(f"Source '{source_table}' is already assigned to another workspace; it must be released or force-reassigned by an administrator", 409)
        now = time.time()
        if owner:
            await self.db.execute("UPDATE ic_source_assignments SET workspace_id=?, assigned_by=?, assigned_at=?, note=? WHERE source_table=?", (ws, actor, now, note, source_table))
        else:
            await self.db.execute("INSERT INTO ic_source_assignments VALUES (?,?,?,?,?)", (source_table, ws, actor, now, note))
        await self._audit_log(actor, "intelligence.source.assign", {"workspace_id": ws, "source_table": source_table, "previous_owner": owner, "forced": bool(force and owner and owner != ws),
                                                                      "by_platform_admin": by_admin})
        return {"source_table": source_table, "workspace_id": ws, "assigned_by": actor, "assigned_at": now, "previous_owner": owner}

    async def release_source(self, ws: str, source_table: str, actor: str) -> None:
        if await self.source_owner(source_table) != ws:
            raise IntelligenceError("Source is not assigned to this workspace", 404)
        await self.db.execute("DELETE FROM ic_source_assignments WHERE source_table=? AND workspace_id=?", (source_table, ws))
        await self._audit_log(actor, "intelligence.source.release", {"workspace_id": ws, "source_table": source_table})

    async def list_assignments(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT * FROM ic_source_assignments WHERE workspace_id=? ORDER BY source_table", (ws,))

    # ------------------------------------------------------------------ onboarding: what can be ingested right now
    async def ingestion_readiness(self, ws: str, adapters: Dict[str, Any]) -> Dict[str, Any]:
        """For every adapter: how many source rows exist, how many this workspace already ingested, who owns an unscoped source, and the
        one next action. This is what turns "an empty workspace" into a guided first run instead of a dead end.

        `pending` compares rows to ingested source records and is an ESTIMATE: it is exact for one-row-one-record adapters and can
        over/under-state for adapters that read a bounded number of rows per run."""
        await self.ensure_schema()
        if not await self.workspace_exists(ws):
            raise IntelligenceError(f"Workspace '{ws}' does not exist", 404)
        items: List[Dict[str, Any]] = []
        # A copy: counting a source may import the API package, which can register further adapters.
        for ad in list(adapters.values()):
            available = await ad.available_count(self.db, ws)
            rec = await self.db.fetchone("SELECT COUNT(*) AS c, MAX(last_ingested_at) AS last FROM ic_source_records WHERE workspace_id=? AND source_table=?", (ws, ad.source_table))
            ingested = int(rec["c"]) if rec else 0
            last = await self.db.fetchone("SELECT status, started_at, completed_at FROM ic_batches WHERE workspace_id=? AND adapter_id=? ORDER BY started_at DESC LIMIT 1", (ws, ad.adapter_id))
            owner = None if ad.workspace_scoped else await self.source_owner(ad.source_table)
            if available is None:
                state = "source_missing"
            elif available == 0:
                state = "no_source_data"
            elif owner and owner != ws:
                state = "owned_elsewhere"
            elif ingested == 0:
                state = "ready"
            elif available > ingested:
                state = "new_data"
            else:
                state = "synced"
            hint = {
                "source_missing": f"Nothing has produced this data yet. {ad.produced_by}.",
                "no_source_data": f"The source exists but is empty. {ad.produced_by}.",
                "owned_elsewhere": "This source is assigned to another workspace. An administrator can release or reassign it (Settings, Advanced mode).",
                "ready": "Data is available and has not been ingested yet.",
                "new_data": "There is more source data than has been ingested. Ingest again to bring it in (safe to repeat).",
                "synced": "Everything available has been ingested.",
            }[state]
            items.append({
                "adapter_id": ad.adapter_id, "description": ad.description, "source_table": ad.source_table, "workspace_scoped": ad.workspace_scoped,
                "produced_by": ad.produced_by, "ui_path": ad.ui_path, "source_rows_available": available, "records_ingested": ingested,
                "pending_estimate": max(0, (available or 0) - ingested) if state in ("ready", "new_data") else 0, "state": state,
                "runnable": state in ("ready", "new_data"), "needs_assignment": (not ad.workspace_scoped) and owner is None,
                "owner": None if ad.workspace_scoped else ("this_workspace" if owner == ws else ("another_workspace" if owner else None)),
                "last_batch": ({"status": last["status"], "started_at": last["started_at"], "completed_at": last["completed_at"]} if last else None),
                # a 'running' row older than 30 minutes is a batch whose process died, not a live run: it must not block new runs forever
                "running": bool(last and last["status"] == "running" and time.time() - float(last["started_at"]) < 1800),
                "last_ingested_at": rec["last"] if rec else None, "hint": hint,
            })
        runnable = [i for i in items if i["runnable"]]
        return {"workspace_id": ws, "items": items,
                "summary": {"adapters": len(items), "with_data": sum(1 for i in items if (i["source_rows_available"] or 0) > 0), "runnable": len(runnable),
                            "needs_assignment": sum(1 for i in runnable if i["needs_assignment"]),
                            "total_available": sum(i["source_rows_available"] or 0 for i in items), "total_ingested": sum(i["records_ingested"] for i in items)}}

    # ------------------------------------------------------------------ checkpoints (resumable / incremental)
    async def get_checkpoint(self, ws: str, adapter_id: str) -> float:
        r = await self.db.fetchone("SELECT high_water FROM ic_checkpoints WHERE workspace_id=? AND adapter_id=?", (ws, adapter_id))
        return float(r["high_water"]) if r else 0.0

    async def set_checkpoint(self, ws: str, adapter_id: str, high_water: float, batch_id: str) -> None:
        now = time.time()
        if await self.db.fetchone("SELECT 1 AS x FROM ic_checkpoints WHERE workspace_id=? AND adapter_id=?", (ws, adapter_id)):
            await self.db.execute("UPDATE ic_checkpoints SET high_water=?, batch_id=?, updated_at=? WHERE workspace_id=? AND adapter_id=? AND high_water<=?", (high_water, batch_id, now, ws, adapter_id, high_water))
        else:
            await self.db.execute("INSERT INTO ic_checkpoints VALUES (?,?,?,?,?)", (ws, adapter_id, high_water, batch_id, now))

    async def reset_checkpoint(self, ws: str, adapter_id: str, actor: str) -> None:
        await self.db.execute("DELETE FROM ic_checkpoints WHERE workspace_id=? AND adapter_id=?", (ws, adapter_id))
        await self._audit_log(actor, "intelligence.checkpoint.reset", {"workspace_id": ws, "adapter_id": adapter_id})

    async def list_checkpoints(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT * FROM ic_checkpoints WHERE workspace_id=? ORDER BY adapter_id", (ws,))

    # ------------------------------------------------------------------ persisted data-quality issues
    async def sync_dq_issues(self, ws: str) -> Dict[str, int]:
        """Persist the computed checks as issues with a lifecycle. Issues that are no longer detected are auto-resolved (never deleted)."""
        await self.ensure_schema()
        now = time.time()
        seen: set = set()
        opened = 0
        for cid, sev, why, action, sql, extra in self._dq_checks(ws, (await self.get_settings(ws))["stale_asset_days"]):
            for r in await self.db.fetchall(sql + " LIMIT 5000", (ws,) + extra):
                key = (cid, str(r["id"]))
                seen.add(key)
                row = await self.db.fetchone("SELECT issue_id, status FROM ic_dq_issues WHERE workspace_id=? AND check_id=? AND entity_id=?", (ws, cid, key[1]))
                if row is None:
                    await self.db.execute("INSERT INTO ic_dq_issues (issue_id,workspace_id,check_id,entity_id,severity,description,recommended_action,status,first_detected,last_detected) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                          (str(uuid.uuid4()), ws, cid, key[1], sev, why, action, "open", now, now))
                    opened += 1
                else:
                    reopen = row["status"] == "resolved"        # it came back
                    await self.db.execute("UPDATE ic_dq_issues SET last_detected=?, severity=?" + (", status='open', resolved_at=NULL, resolved_by=NULL" if reopen else "") + " WHERE issue_id=?", (now, sev, row["issue_id"]))
                    opened += int(reopen)
        auto = 0
        for r in await self.db.fetchall("SELECT issue_id, check_id, entity_id FROM ic_dq_issues WHERE workspace_id=? AND status IN ('open','acknowledged')", (ws,)):
            if (r["check_id"], r["entity_id"]) not in seen:
                await self.db.execute("UPDATE ic_dq_issues SET status='resolved', resolved_at=?, resolved_by='system', resolution_note='no longer detected' WHERE issue_id=?", (now, r["issue_id"]))
                auto += 1
        return {"opened_or_reopened": opened, "auto_resolved": auto, "detected": len(seen)}

    async def list_dq_issues(self, ws: str, status: Optional[str] = None, check: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self._clamp(limit, offset)
        where, p = "workspace_id=?", [ws]
        for col, v in (("status", status), ("check_id", check)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM ic_dq_issues WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT * FROM ic_dq_issues WHERE {where} ORDER BY last_detected DESC, issue_id LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def resolve_dq_issue(self, ws: str, issue_id: str, status: str, actor: str, note: Optional[str]) -> Dict[str, Any]:
        if status not in v2.DQ_STATUSES:
            raise IntelligenceError(f"status must be one of {list(v2.DQ_STATUSES)}", 422)
        if status in ("resolved", "wont_fix") and not (note or "").strip():
            raise IntelligenceError("A resolution note is required", 422)
        row = await self.db.fetchone("SELECT * FROM ic_dq_issues WHERE workspace_id=? AND issue_id=?", (ws, issue_id))
        if not row:
            raise IntelligenceError("Issue not found", 404)
        done = status in ("resolved", "wont_fix")
        await self.db.execute("UPDATE ic_dq_issues SET status=?, resolved_at=?, resolved_by=?, resolution_note=? WHERE issue_id=?", (status, time.time() if done else None, actor if done else None, (note or "")[:2000] or None, issue_id))
        await self._audit_log(actor, "intelligence.dq.update", {"workspace_id": ws, "issue_id": issue_id, "from": row["status"], "to": status})
        return await self.db.fetchone("SELECT * FROM ic_dq_issues WHERE issue_id=?", (issue_id,))

    # ------------------------------------------------------------------ saved views / settings
    async def save_view(self, ws: str, owner: str, screen: str, name: str, definition: Dict[str, Any], shared: bool = False) -> Dict[str, Any]:
        await self.ensure_schema()
        name = name.strip()
        if not name or len(name) > 80 or screen not in {"assets", "findings", "evidence", "events", "correlations", "risks", "identities"}:
            raise IntelligenceError("invalid view name or screen", 422)
        d = json.dumps(nz.redact(definition), sort_keys=True)
        if len(d) > 8000:
            raise IntelligenceError("view definition too large", 422)
        row = await self.db.fetchone("SELECT view_id FROM ic_saved_views WHERE workspace_id=? AND owner=? AND screen=? AND name=?", (ws, owner, screen, name))
        if row:
            await self.db.execute("UPDATE ic_saved_views SET definition=?, shared=? WHERE view_id=?", (d, int(shared), row["view_id"]))
            vid = row["view_id"]
        else:
            vid = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ic_saved_views VALUES (?,?,?,?,?,?,?,?)", (vid, ws, owner, screen, name, d, int(shared), time.time()))
        return {**await self.db.fetchone("SELECT * FROM ic_saved_views WHERE view_id=?", (vid,)), "definition": json.loads(d)}

    async def list_views(self, ws: str, owner: str, screen: Optional[str] = None) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        sql, p = "SELECT * FROM ic_saved_views WHERE workspace_id=? AND (owner=? OR shared=1)", [ws, owner]
        if screen:
            sql += " AND screen=?"; p.append(screen)
        return [{**r, "definition": json.loads(r["definition"])} for r in await self.db.fetchall(sql + " ORDER BY screen, name", tuple(p))]

    async def delete_view(self, ws: str, owner: str, view_id: str) -> None:
        row = await self.db.fetchone("SELECT owner FROM ic_saved_views WHERE workspace_id=? AND view_id=?", (ws, view_id))
        if not row:
            raise IntelligenceError("View not found", 404)
        if row["owner"] != owner:
            raise IntelligenceError("Only the owner can delete a view", 403)
        await self.db.execute("DELETE FROM ic_saved_views WHERE view_id=?", (view_id,))

    async def get_settings(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        out = dict(SETTING_DEFAULTS)
        for r in await self.db.fetchall("SELECT key, value FROM ic_settings WHERE workspace_id=?", (ws,)):
            if r["key"] in SETTING_KEYS:
                out[r["key"]] = json.loads(r["value"])
        return out

    async def set_setting(self, ws: str, key: str, value: Any, actor: str) -> Dict[str, Any]:
        if key not in SETTING_KEYS:
            raise IntelligenceError(f"unknown setting '{key}'; allowed: {sorted(SETTING_KEYS)}", 422)
        typ, lo, hi = SETTING_KEYS[key]
        if typ is bool:
            if not isinstance(value, bool):
                raise IntelligenceError(f"{key} must be true or false", 422)
        elif isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
            raise IntelligenceError(f"{key} must be an integer between {lo} and {hi}", 422)
        now = time.time()
        if await self.db.fetchone("SELECT 1 AS x FROM ic_settings WHERE workspace_id=? AND key=?", (ws, key)):
            await self.db.execute("UPDATE ic_settings SET value=?, updated_by=?, updated_at=? WHERE workspace_id=? AND key=?", (json.dumps(value), actor, now, ws, key))
        else:
            await self.db.execute("INSERT INTO ic_settings VALUES (?,?,?,?,?)", (ws, key, json.dumps(value), actor, now))
        await self._audit_log(actor, "intelligence.setting", {"workspace_id": ws, "key": key, "value": value})
        return await self.get_settings(ws)

    # ------------------------------------------------------------------ asset merge review (reversible, non-destructive)
    async def suggest_merges(self, ws: str, actor: str = "system") -> Dict[str, int]:
        """Deterministic candidates only: a subdomain and a hostname asset with the SAME canonical FQDN. Never auto-approved."""
        await self.ensure_schema()
        rid, ver, conf = MERGE_RULE
        pairs = await self.db.fetchall(
            "SELECT a.asset_id AS p, b.asset_id AS s, a.canonical_key AS k FROM ic_assets a JOIN ic_assets b ON b.workspace_id=a.workspace_id AND b.canonical_key=a.canonical_key "
            "WHERE a.workspace_id=? AND a.asset_type='subdomain' AND b.asset_type='hostname'", (ws,))
        created = 0
        for r in pairs:
            if await self.db.fetchone("SELECT 1 AS x FROM ic_asset_merges WHERE workspace_id=? AND primary_id=? AND secondary_id=?", (ws, r["p"], r["s"])):
                continue
            expl = json.dumps({"rule": rid, "rule_version": ver, "matching_attribute": "canonical_key", "value": r["k"], "types": ["subdomain", "hostname"],
                               "why": "Same FQDN observed as a DNS-discovered subdomain and as a service host; they are plausibly one host but were produced by different evidence."})
            await self.db.execute("INSERT INTO ic_asset_merges (merge_id,workspace_id,primary_id,secondary_id,rule_id,confidence,explanation,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), ws, r["p"], r["s"], rid, conf, expl, "suggested", time.time()))
            created += 1
        return {"candidates": len(pairs), "created": created}

    async def list_merges(self, ws: str, status: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self._clamp(limit, offset)
        where, p = "m.workspace_id=?", [ws]
        if status:
            where += " AND m.status=?"; p.append(status)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM ic_asset_merges m WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(
            f"SELECT m.*, a.display_name AS primary_name, a.asset_type AS primary_type, b.display_name AS secondary_name, b.asset_type AS secondary_type FROM ic_asset_merges m "
            f"JOIN ic_assets a ON a.asset_id=m.primary_id JOIN ic_assets b ON b.asset_id=m.secondary_id WHERE {where} ORDER BY m.created_at DESC, m.merge_id LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": [{**r, "explanation": json.loads(r["explanation"])} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def decide_merge(self, ws: str, merge_id: str, decision: str, actor: str, comment: Optional[str]) -> Dict[str, Any]:
        """approve | reject (from suggested) | reverse (from approved). Approval hides nothing destructively: it records an alias."""
        row = await self.db.fetchone("SELECT * FROM ic_asset_merges WHERE workspace_id=? AND merge_id=?", (ws, merge_id))
        if not row:
            raise IntelligenceError("Merge suggestion not found", 404)
        allowed = {"approve": ("suggested",), "reject": ("suggested",), "reverse": ("approved",)}
        if decision not in allowed:
            raise IntelligenceError("decision must be approve, reject or reverse", 422)
        if row["status"] not in allowed[decision]:
            raise IntelligenceError(f"Cannot {decision} a merge that is '{row['status']}'", 409)
        if not (comment or "").strip():
            raise IntelligenceError("A comment is required for every merge decision", 422)
        new = {"approve": "approved", "reject": "rejected", "reverse": "reversed"}[decision]
        if decision == "approve":                              # an asset may be the secondary of only one approved merge
            if await self.db.fetchone("SELECT 1 AS x FROM ic_asset_merges WHERE workspace_id=? AND secondary_id=? AND status='approved'", (ws, row["secondary_id"])):
                raise IntelligenceError("The secondary asset is already merged into another asset", 409)
        await self.db.execute("UPDATE ic_asset_merges SET status=?, decided_by=?, decided_at=?, decision_comment=? WHERE merge_id=?", (new, actor, time.time(), comment[:2000], merge_id))
        await self._emit(ws, "asset.updated", "asset", row["primary_id"], "analyst", str(uuid.uuid4()), f"merge:{merge_id}:{new}", {"merge": new, "secondary": row["secondary_id"]})
        await self._audit_log(actor, f"intelligence.merge.{decision}", {"workspace_id": ws, "merge_id": merge_id, "primary": row["primary_id"], "secondary": row["secondary_id"]})
        return await self.db.fetchone("SELECT * FROM ic_asset_merges WHERE merge_id=?", (merge_id,))

    async def asset_group(self, ws: str, asset_id: str) -> List[str]:
        """The asset plus every secondary merged into it by an APPROVED merge (the effective view of one real-world entity)."""
        rows = await self.db.fetchall("SELECT secondary_id FROM ic_asset_merges WHERE workspace_id=? AND primary_id=? AND status='approved'", (ws, asset_id))
        return [asset_id] + [r["secondary_id"] for r in rows]

    async def merged_into(self, ws: str, asset_id: str) -> Optional[str]:
        r = await self.db.fetchone("SELECT primary_id FROM ic_asset_merges WHERE workspace_id=? AND secondary_id=? AND status='approved'", (ws, asset_id))
        return r["primary_id"] if r else None
