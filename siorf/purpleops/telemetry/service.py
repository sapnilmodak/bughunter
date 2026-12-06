"""Telemetry ingestion: authenticated sources push batches; every record is normalized, redacted, de-duplicated and stored with a hash of the original, or dead-lettered with the reason.

Backpressure is explicit: oversize batches are refused (413) and a source over its per-minute budget gets 429. Nothing is queued in memory, so an accepted response means the rows are committed."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.base import PXBase
from siorf.purpleops.metrics import PMET
from siorf.purpleops.telemetry.normalize import FORMATS, Rejected, flatten_otlp, normalize
from siorf.purpleops.telemetry.redact import redact, redact_string
from siorf.utils.credential_crypto import CredentialEncryptionError, decrypt_credential, encrypt_credential

MAX_BATCH = 1000
MAX_RECORD_BYTES = 64 * 1024
MAX_ATTEMPTS = 5
SIGNATURE_WINDOW = 300.0
EVENT_COLUMNS = ("event_id", "workspace_id", "source_id", "control_id", "source_event_id", "dedup_key", "category", "event_type", "event_time", "ingested_at", "asset_id", "asset_ref", "identity_ref",
                 "severity", "outcome", "rule_ref", "src_ip", "dst_ip", "host", "user_name", "process_name", "correlation_ref", "techniques", "campaign_id", "validation_id", "raw", "raw_sha256", "notes", "redactions")


def canonical_bytes(record: Any) -> bytes:
    return (record if isinstance(record, str) else json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)).encode("utf-8", "replace")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class TelemetryService(PXBase):
    # ------------------------------------------------------------------ sources
    def _source_out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k not in ("token_hash", "workspace_id", "window_start", "window_count", "signing_secret_enc")}
        out["require_signature"] = bool(r["require_signature"])
        out["redact_fields"] = self.jl(r["redact_fields"], [])
        out["enabled"] = bool(r["enabled"])
        out["push_enabled"] = bool(r["token_hash"])
        return out

    async def create_source(self, ws: str, actor: Actor, name: str, fmt: str, control_id: Optional[str] = None, retention_days: int = 90, rate_per_min: int = 6000, redact_fields: Optional[List[str]] = None,
                            push: bool = True, require_signature: bool = False) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not name or len(name) > 120:
            raise _err("name is required (max 120 characters)", 422)
        if fmt not in FORMATS:
            raise _err(f"format must be one of {list(FORMATS)}", 422)
        if not 1 <= int(retention_days) <= 3650 or not 1 <= int(rate_per_min) <= 600000:
            raise _err("retention_days must be 1-3650 and rate_per_min 1-600000", 422)
        if control_id and not await self.db.fetchone("SELECT 1 AS x FROM px_controls WHERE workspace_id=? AND control_id=?", (ws, control_id)):
            raise _err("security control not found", 404)
        sid, token = str(uuid.uuid4()), secrets.token_urlsafe(32) if push else None
        signing, signing_enc = self._new_signing_secret() if push and require_signature else (None, None)
        try:
            await self.db.execute("INSERT INTO px_telemetry_sources (source_id,workspace_id,control_id,name,format,token_hash,enabled,retention_days,rate_per_min,redact_fields,require_signature,signing_secret_enc,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (sid, ws, control_id, name, fmt, token_hash(token) if token else None, 1, int(retention_days), int(rate_per_min), self.js([str(f)[:80] for f in (redact_fields or [])][:50]), 1 if signing else 0, signing_enc, actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a telemetry source with this name already exists", 409)
            raise
        out = await self.get_source(ws, sid)
        if token:
            out["token"] = token                                     # shown exactly once
        if signing:
            out["signing_secret"] = signing
        return out

    async def source_row(self, ws: str, source_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_telemetry_sources WHERE workspace_id=? AND source_id=?", (ws, source_id))
        if not r:
            raise _err("telemetry source not found", 404)
        return r

    async def get_source(self, ws: str, source_id: str) -> Dict[str, Any]:
        return self._source_out(await self.source_row(ws, source_id))

    async def list_sources(self, ws: str, limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        rows = await self.db.fetchall(f"SELECT * FROM px_telemetry_sources WHERE workspace_id=? ORDER BY name LIMIT {limit} OFFSET {offset}", (ws,))
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_telemetry_sources WHERE workspace_id=?", (ws,)))["n"]
        return {"items": [self._source_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def rotate_token(self, ws: str, source_id: str) -> Dict[str, Any]:
        row = await self.source_row(ws, source_id)
        token = secrets.token_urlsafe(32)
        signing, enc = self._new_signing_secret() if row["require_signature"] else (None, None)
        await self.db.execute("UPDATE px_telemetry_sources SET token_hash=?, signing_secret_enc=?, rotated_at=? WHERE workspace_id=? AND source_id=?", (token_hash(token), enc, self._now(), ws, source_id))
        return {**await self.get_source(ws, source_id), "token": token, **({"signing_secret": signing} if signing else {})}

    @staticmethod
    def _new_signing_secret() -> tuple:
        value = secrets.token_urlsafe(32)
        try:
            return value, encrypt_credential(value)
        except CredentialEncryptionError as exc:
            raise _err(f"a signing secret cannot be stored: {exc}", 503)

    def verify_signature(self, source: Dict[str, Any], timestamp: Optional[str], signature: Optional[str], body: bytes) -> None:
        """For sources that require it: X-Ingest-Signature = "sha256=" + HMAC-SHA256(signing secret, timestamp + "." + body as sent), X-Ingest-Timestamp within five minutes."""
        if not source["require_signature"]:
            return
        try:
            fresh = abs(self._now() - float(timestamp or "")) <= SIGNATURE_WINDOW
            secret = decrypt_credential(source["signing_secret_enc"] or "")
        except (ValueError, CredentialEncryptionError):
            fresh, secret = False, ""
        expected = "sha256=" + hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
        if not (fresh and secret and hmac.compare_digest(expected, signature or "")):
            raise _err("missing, stale or wrong request signature", 401)

    # ------------------------------------------------------------------ Phase 5 agent observations
    async def import_agent_results(self, ws: str, source_id: str, campaign_id: str, since: float) -> Dict[str, Any]:
        """Signed diagnostic results the agent framework already accepted become events, so they can be correlated. Re-importing stores nothing new."""
        source = await self.source_row(ws, source_id)
        if source["format"] != "generic":
            raise _err("agent results need a source with the generic format", 422)
        try:
            rows = await self.db.fetchall("SELECT r.result_id, r.task_id, r.status, r.output, r.output_sha256, r.received_at, r.evidence_artifact_id, t.asset_id, t.capability_id, t.agent_id FROM af_task_results r JOIN af_tasks t ON t.task_id=r.task_id AND t.workspace_id=r.workspace_id "
                                          "WHERE r.workspace_id=? AND t.campaign_id=? AND r.received_at>=? ORDER BY r.received_at LIMIT ?", (ws, campaign_id, since, MAX_BATCH))
        except Exception as exc:
            raise _err(f"the agent framework has no data in this deployment ({type(exc).__name__})", 409)
        if not rows:
            return {"received": 0, "accepted": 0, "duplicates": 0, "rejected": 0}
        records = [{"source_event_id": r["result_id"], "timestamp": r["received_at"], "category": "configuration", "event_type": f"agent.{r['capability_id']}", "outcome": "success" if r["status"] == "succeeded" else "failure",
                    "correlation_ref": r["task_id"], "agent_id": r["agent_id"], "output": self.jl(r["output"], r["output"]), "output_sha256": r["output_sha256"], "evidence_artifact_id": r["evidence_artifact_id"]} for r in rows]
        out = await self.ingest(source, records, enforce_budget=False)
        for r in rows:
            await self.db.execute("UPDATE px_events SET asset_id=?, campaign_id=? WHERE workspace_id=? AND source_id=? AND source_event_id=?", (r["asset_id"], campaign_id, ws, source_id, r["result_id"]))
        return out

    async def set_enabled(self, ws: str, source_id: str, enabled: bool) -> Dict[str, Any]:
        await self.source_row(ws, source_id)
        await self.db.execute("UPDATE px_telemetry_sources SET enabled=? WHERE workspace_id=? AND source_id=?", (1 if enabled else 0, ws, source_id))
        return await self.get_source(ws, source_id)

    async def authenticate(self, source_id: str, token: str) -> Dict[str, Any]:
        """Push authentication. The same answer for an unknown source, a wrong token and a disabled source."""
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_telemetry_sources WHERE source_id=?", (source_id,))
        ok = hmac.compare_digest((r or {}).get("token_hash") or "0" * 64, token_hash(token or ""))
        if not (r and ok and r["enabled"] and r["token_hash"]):
            raise _err("invalid telemetry source credentials", 401)
        return r

    async def _budget(self, source: Dict[str, Any], n: int) -> None:
        now = self._now()
        for _ in range(3):                              # a concurrent batch may open the new window between the two statements: look again before refusing
            res = await self.db.execute("UPDATE px_telemetry_sources SET window_count=window_count+? WHERE source_id=? AND window_start>? AND window_count+?<=rate_per_min", (n, source["source_id"], now - 60, n))
            if res.rowcount == 1:
                return
            res = await self.db.execute("UPDATE px_telemetry_sources SET window_start=?, window_count=? WHERE source_id=? AND (window_start IS NULL OR window_start<=?) AND ?<=rate_per_min", (now, n, source["source_id"], now - 60, n))
            if res.rowcount == 1:
                return
            r = await self.db.fetchone("SELECT window_start, window_count, rate_per_min FROM px_telemetry_sources WHERE source_id=?", (source["source_id"],))
            if n > r["rate_per_min"] or (r["window_start"] or 0) > now - 60 and r["window_count"] + n > r["rate_per_min"]:
                break
        PMET.inc("events", "rate_limited", n=n)
        raise _err("rate limit of this telemetry source reached; retry later", 429)

    # ------------------------------------------------------------------ ingest
    async def _assets(self, ws: str, refs: List[str]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        values = sorted({v for r in refs for v in (r, r.lower())})
        for i in range(0, len(values), 400):
            chunk = values[i:i + 400]
            marks = ",".join("?" * len(chunk))
            for row in await self.db.fetchall(f"SELECT id_value, asset_id FROM ic_asset_identifiers WHERE workspace_id=? AND id_value IN ({marks})", (ws, *chunk)):
                out[row["id_value"].lower()] = row["asset_id"]
        return out

    async def _prepare(self, source: Dict[str, Any], record: Any, now: float) -> Dict[str, Any]:
        raw = canonical_bytes(record)
        if len(raw) > MAX_RECORD_BYTES:
            raise Rejected("record is larger than 64 KB")
        ev, notes = normalize(source["format"], record, now)
        clean, n = redact(record, self.jl(source["redact_fields"], []))
        for k in ("event_type", "process_name", "user_name", "identity_ref", "correlation_ref"):
            if ev.get(k):
                ev[k], m = redact_string(ev[k])
        sha = hashlib.sha256(raw).hexdigest()
        ref = ev.get("source_event_id")
        ev.update(event_id=str(uuid.uuid4()), workspace_id=source["workspace_id"], source_id=source["source_id"], control_id=source["control_id"], ingested_at=now,
                  dedup_key=("id:" + ref) if ref else ("sha:" + sha), raw=clean if isinstance(clean, str) else json.dumps(clean, sort_keys=True, default=str), raw_sha256=sha, notes=self.js(notes), redactions=n)
        return ev

    async def ingest(self, source: Dict[str, Any], records: Any, dead_letter: bool = True, enforce_budget: bool = True) -> Dict[str, Any]:
        """`source` is a full source row (from `authenticate` or `source_row`)."""
        await self.ensure_schema()
        if source["format"] == "otlp" and isinstance(records, dict):
            records = flatten_otlp(records)
        if not isinstance(records, list) or not records:
            raise _err("records must be a non-empty list", 422)
        if len(records) > MAX_BATCH:
            raise _err(f"at most {MAX_BATCH} records per batch", 413)
        if enforce_budget:
            await self._budget(source, len(records))
        ws, now = source["workspace_id"], self._now()
        prepared: List[Dict[str, Any]] = []
        dead: List[tuple] = []
        for rec in records:
            try:
                prepared.append(await self._prepare(source, rec, now))
            except Rejected as exc:
                clean = redact(rec, self.jl(source["redact_fields"], []))[0]
                text = clean if isinstance(clean, str) else json.dumps(clean, sort_keys=True, default=str)
                dead.append((str(uuid.uuid4()), ws, source["source_id"], str(exc)[:500], text[:MAX_RECORD_BYTES], hashlib.sha256(canonical_bytes(rec)).hexdigest(), 0, "open", now))
        keys = sorted({e["dedup_key"] for e in prepared})
        seen: set = set()
        for i in range(0, len(keys), 400):
            chunk = keys[i:i + 400]
            marks = ",".join("?" * len(chunk))
            seen |= {r["dedup_key"] for r in await self.db.fetchall(f"SELECT dedup_key FROM px_events WHERE workspace_id=? AND source_id=? AND dedup_key IN ({marks})", (ws, source["source_id"], *chunk))}
        fresh, duplicates = [], 0
        for e in prepared:
            if e["dedup_key"] in seen:
                duplicates += 1
                continue
            seen.add(e["dedup_key"])
            fresh.append(e)
        refs = [r for e in fresh for r in (e.get("asset_ref"), e.get("host"), e.get("dst_ip")) if r]
        assets = await self._assets(ws, refs) if refs else {}
        for e in fresh:
            e["asset_id"] = next((assets[r.lower()] for r in (e.get("asset_ref"), e.get("host"), e.get("dst_ip")) if r and r.lower() in assets), None)
            e["techniques"] = self.js(e["techniques"])
        await self.bulk_insert(f"INSERT INTO px_events ({','.join(EVENT_COLUMNS)}) VALUES ({','.join('?' * len(EVENT_COLUMNS))}) ON CONFLICT DO NOTHING", [tuple(e.get(c) for c in EVENT_COLUMNS) for e in fresh])
        if dead_letter:
            await self.bulk_insert("INSERT INTO px_dead_letters (dl_id,workspace_id,source_id,reason,payload,sha256,attempts,status,received_at) VALUES (?,?,?,?,?,?,?,?,?)", dead)
        await self.db.execute("UPDATE px_telemetry_sources SET last_event_at=?, accepted=accepted+?, rejected=rejected+?, duplicates=duplicates+? WHERE source_id=?", (now, len(fresh), len(dead), duplicates, source["source_id"]))
        if source["control_id"] and fresh:
            await self.db.execute("UPDATE px_controls SET last_sync_at=?, integration_status='receiving' WHERE workspace_id=? AND control_id=?", (now, ws, source["control_id"]))
        for result, n in (("accepted", len(fresh)), ("rejected", len(dead)), ("duplicate", duplicates)):
            if n:
                PMET.inc("events", result, n=n)
        return {"received": len(records), "accepted": len(fresh), "duplicates": duplicates, "rejected": len(dead), "reasons": sorted({d[3] for d in dead})[:10], "event_ids": [e["event_id"] for e in fresh]}

    # ------------------------------------------------------------------ dead letters
    async def dead_letters(self, ws: str, source_id: Optional[str] = None, status: str = "open", limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=? AND status=?", [ws, status]
        if source_id:
            where += " AND source_id=?"
            p.append(source_id)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_dead_letters WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT dl_id,source_id,reason,payload,sha256,attempts,status,received_at,resolved_at FROM px_dead_letters WHERE {where} ORDER BY received_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def retry_dead_letter(self, ws: str, dl_id: str) -> Dict[str, Any]:
        """Reprocesses the stored (redacted) payload, e.g. after a source format was corrected. At most MAX_ATTEMPTS times."""
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_dead_letters WHERE workspace_id=? AND dl_id=?", (ws, dl_id))
        if not r:
            raise _err("dead letter not found", 404)
        if r["status"] != "open":
            raise _err(f"dead letter is already {r['status']}", 409)
        claim = await self.db.execute("UPDATE px_dead_letters SET attempts=attempts+1 WHERE dl_id=? AND attempts=? AND attempts<?", (dl_id, r["attempts"], MAX_ATTEMPTS))
        if claim.rowcount != 1:
            raise _err(f"retry limit of {MAX_ATTEMPTS} reached (or another retry is running)", 409)
        source = await self.source_row(ws, r["source_id"])
        try:
            record = json.loads(r["payload"])
        except ValueError:
            record = r["payload"]
        res = await self.ingest(source, [record], dead_letter=False, enforce_budget=False)
        status = "resolved" if not res["rejected"] else ("exhausted" if r["attempts"] + 1 >= MAX_ATTEMPTS else "open")
        await self.db.execute("UPDATE px_dead_letters SET status=?, reason=?, resolved_at=? WHERE dl_id=?", (status, (res["reasons"] or [r["reason"]])[0], self._now() if status == "resolved" else None, dl_id))
        return {"dl_id": dl_id, "status": status, "result": res}

    async def discard_dead_letter(self, ws: str, dl_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        res = await self.db.execute("UPDATE px_dead_letters SET status='discarded', resolved_at=? WHERE workspace_id=? AND dl_id=? AND status IN ('open','exhausted')", (self._now(), ws, dl_id))
        if res.rowcount != 1:
            raise _err("no open dead letter with this id", 404)
        return {"dl_id": dl_id, "status": "discarded"}

    # ------------------------------------------------------------------ search
    def _event_out(self, r: Dict[str, Any], detail: bool = False) -> Dict[str, Any]:
        out = {k: r[k] for k in EVENT_COLUMNS if k not in ("workspace_id", "raw", "notes", "dedup_key")}
        out["techniques"] = self.jl(r["techniques"], [])
        if detail:
            out["original"] = self.jl(r["raw"], r["raw"])
            out["normalization_notes"] = self.jl(r["notes"], [])
            out["source_reference"] = {"source_id": r["source_id"], "source_event_id": r["source_event_id"], "original_sha256": r["raw_sha256"],
                                       "note": "the hash is of the record as received; the stored copy has secrets redacted"}
        return out

    async def search(self, ws: str, filters: Dict[str, Any], limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col in ("source_id", "control_id", "category", "asset_id", "severity", "outcome", "rule_ref", "host", "user_name", "src_ip", "dst_ip", "correlation_ref", "validation_id", "campaign_id", "source_event_id"):
            if filters.get(col):
                where += f" AND {col}=?"
                p.append(str(filters[col])[:512])
        if filters.get("since") is not None:
            where += " AND event_time>=?"
            p.append(float(filters["since"]))
        if filters.get("until") is not None:
            where += " AND event_time<=?"
            p.append(float(filters["until"]))
        if filters.get("q"):
            q = str(filters["q"])[:200].lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
            where += " AND (LOWER(raw) LIKE ? ESCAPE '!' OR LOWER(event_type) LIKE ? ESCAPE '!')"
            p += [f"%{q}%", f"%{q}%"]
        if filters.get("technique"):
            where += " AND techniques LIKE ?"
            p.append(f'%"{str(filters["technique"])[:12]}"%')
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_events WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_events WHERE {where} ORDER BY event_time DESC, event_id LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._event_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_event(self, ws: str, event_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_events WHERE workspace_id=? AND event_id=?", (ws, event_id))
        if not r:
            raise _err("event not found", 404)
        return self._event_out(r, detail=True)

    # ------------------------------------------------------------------ retention
    async def purge_expired(self, ws: Optional[str] = None) -> Dict[str, int]:
        """Deletes events and dead letters older than their source's retention. Events cited by a validation correlation are kept (they are evidence)."""
        await self.ensure_schema()
        now, events, dead = self._now(), 0, 0
        rows = await self.db.fetchall("SELECT source_id, retention_days FROM px_telemetry_sources" + (" WHERE workspace_id=?" if ws else ""), (ws,) if ws else ())
        for s in rows:
            cutoff = now - s["retention_days"] * 86400
            pinned = " AND event_id NOT IN (SELECT event_id FROM px_correlations)"
            events += max(0, (await self.db.execute("DELETE FROM px_events WHERE source_id=? AND ingested_at<?" + pinned, (s["source_id"], cutoff))).rowcount)
            dead += max(0, (await self.db.execute("DELETE FROM px_dead_letters WHERE source_id=? AND received_at<?", (s["source_id"], cutoff))).rowcount)
        return {"events_deleted": events, "dead_letters_deleted": dead}
