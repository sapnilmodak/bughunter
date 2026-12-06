"""Signed custody checkpoints, anchored OUTSIDE the application database.

A checkpoint pins the heads (seq + entry hash) of every hash chain of a workspace at one moment: the custody ledger, the validation and operations audit chains and each campaign's
event chain. It is canonical JSON, signed (Ed25519) and linked to the previous checkpoint by hash, then copied to an external anchor (see anchor.py). Verification recomputes
everything: a rewritten, truncated or re-signed chain no longer matches the anchored heads."""
from __future__ import annotations

import asyncio
import json
import uuid
import weakref
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.store import canonical, scope_tag
from siorf.evidence_intel.anchor import AnchorError, NullAnchor
from siorf.evidence_intel.base import EBase, EMET, sha256
from siorf.storage.postgres import PostgreSQLDatabase

CHAIN_TABLES = {"validation": "vm_events", "operations": "ro_events"}
_WRITERS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = weakref.WeakKeyDictionary()


class CheckpointMixin(EBase):
    @asynccontextmanager
    async def _writer_lock(self, ws: str):
        """One checkpoint writer per workspace. The write-once anchor is filled BEFORE the row is inserted, so a second writer overtaking the insert would leave an anchored
        object with no row (CHECKPOINT_MISSING for ever). The process-wide lock also keeps at most one pooled connection parked on the PostgreSQL advisory lock."""
        async with _WRITERS.setdefault(asyncio.get_running_loop(), asyncio.Lock()):
            if not isinstance(self.db, PostgreSQLDatabase):
                yield
                return
            async with self.db.transaction() as conn:                             # other API/worker processes wait here; released at commit/rollback
                await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", f"ei_checkpoint:{ws}")
                yield

    async def _head(self, sql: str, params: tuple) -> Optional[Dict[str, Any]]:
        try:
            r = await self.db.fetchone(sql, params)
        except Exception:                                    # the optional table (4B/4C) does not exist in this deployment
            return None
        return {"seq": r["seq"], "hash": r["entry_hash"]} if r else None

    async def _heads(self, ws: str) -> Dict[str, Any]:
        heads: Dict[str, Any] = {"custody": await self._head("SELECT seq, entry_hash FROM cg_custody WHERE workspace_id=? ORDER BY seq DESC LIMIT 1", (ws,))}
        for name, table in CHAIN_TABLES.items():
            heads[name] = await self._head(f"SELECT seq, entry_hash FROM {table} WHERE workspace_id=? ORDER BY seq DESC LIMIT 1", (ws,))
        camps: Dict[str, Any] = {}
        for c in await self.db.fetchall("SELECT campaign_id FROM cg_campaigns WHERE workspace_id=? ORDER BY campaign_id LIMIT 500", (ws,)):
            h = await self._head("SELECT seq, entry_hash FROM cg_events WHERE campaign_id=? ORDER BY seq DESC LIMIT 1", (c["campaign_id"],))
            if h:
                camps[c["campaign_id"]] = h
        heads["campaigns"] = camps
        return heads

    async def _last_checkpoint(self, ws: str) -> Optional[Dict[str, Any]]:
        return await self.db.fetchone("SELECT * FROM ei_checkpoints WHERE workspace_id=? ORDER BY checkpoint_seq DESC LIMIT 1", (ws,))

    @staticmethod
    def _anchor_key(ws: str, seq: int) -> str:
        return f"checkpoints/{scope_tag(ws)}/{seq:010d}.json"

    async def create_checkpoint(self, ws: str, actor: Actor, force: bool = False) -> Dict[str, Any]:
        """Sign and anchor the current chain heads. Idempotent: if nothing changed since the last checkpoint no new one is made (unless forced)."""
        await self.ensure_schema()
        key_id = await self.ensure_key()
        async with self._writer_lock(ws):
            return await self._write_checkpoint(ws, actor, force, key_id)

    async def _write_checkpoint(self, ws: str, actor: Actor, force: bool, key_id: str) -> Dict[str, Any]:
        heads = await self._heads(ws)
        for attempt in range(5):
            last = await self._last_checkpoint(ws)
            if last and not force and self.jl(last["body"], {}).get("heads") == heads:
                return {"created": False, "reason": "chain heads unchanged since the last checkpoint", "checkpoint": self._out(last)}
            seq = (last["checkpoint_seq"] + 1) if last else 1
            body = {"format": "anaveshak-custody-checkpoint/1", "workspace_id": ws, "checkpoint_seq": seq, "created_at": self._now(), "key_id": key_id, "heads": heads,
                    "prev_checkpoint_sha256": last["body_sha256"] if last else None}
            raw = canonical(body)
            sig = self.cg.signer.sign(raw)
            status, ref, detail = "unanchored", None, "no external anchor configured"
            if not isinstance(self.anchor, NullAnchor):
                doc = canonical({"format": "anaveshak-anchored-checkpoint/1", "body": raw.decode(), "signature": sig, "key_id": key_id, "public_key_pem": self.cg.signer.public_pem})
                try:
                    ref = self.anchor.put(self._anchor_key(ws, seq), doc)
                    status, detail = "anchored", json.dumps(self.anchor.describe(), default=str)[:500]
                except AnchorError as exc:
                    status, detail = "failed", str(exc)[:300]
            cid = str(uuid.uuid4())
            try:
                await self.db.execute("INSERT INTO ei_checkpoints (checkpoint_id,workspace_id,checkpoint_seq,body,body_sha256,signature,key_id,prev_checkpoint_sha256,anchor_status,anchor_ref,anchor_detail,created_by,created_at) "
                                      "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (cid, ws, seq, raw.decode(), sha256(raw), sig, key_id, body["prev_checkpoint_sha256"], status, ref, detail, actor.user_id, body["created_at"]))
            except Exception as exc:
                if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                    continue                                                      # a concurrent writer took this seq: re-read and retry
                raise
            EMET.inc("checkpoints", status)
            return {"created": True, "checkpoint": self._out(await self.db.fetchone("SELECT * FROM ei_checkpoints WHERE checkpoint_id=?", (cid,)))}
        raise _err("could not create checkpoint (concurrent writers)", 409)

    @staticmethod
    def _out(r: Dict[str, Any]) -> Dict[str, Any]:
        b = json.loads(r["body"])
        return {"checkpoint_id": r["checkpoint_id"], "workspace_id": r["workspace_id"], "checkpoint_seq": r["checkpoint_seq"], "created_at": r["created_at"], "key_id": r["key_id"], "anchor_status": r["anchor_status"],
                "anchor_ref": r["anchor_ref"], "body_sha256": r["body_sha256"], "created_by": r["created_by"], "heads": b.get("heads")}

    async def list_checkpoints(self, ws: str, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ei_checkpoints WHERE workspace_id=?", (ws,)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ei_checkpoints WHERE workspace_id=? ORDER BY checkpoint_seq DESC LIMIT {limit} OFFSET {offset}", (ws,))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset, "anchor": self.anchor.describe()}

    async def _row_hash(self, kind: str, ws: str, cid: Optional[str], seq: int) -> Optional[str]:
        try:
            if kind == "custody":
                r = await self.db.fetchone("SELECT entry_hash FROM cg_custody WHERE workspace_id=? AND seq=?", (ws, seq))
            elif kind == "campaign":
                r = await self.db.fetchone("SELECT entry_hash FROM cg_events WHERE campaign_id=? AND seq=?", (cid, seq))
            else:
                r = await self.db.fetchone(f"SELECT entry_hash FROM {CHAIN_TABLES[kind]} WHERE workspace_id=? AND seq=?", (ws, seq))
        except Exception:
            return None
        return r["entry_hash"] if r else None

    async def verify_checkpoints(self, ws: str) -> Dict[str, Any]:
        """Recompute everything: body hash, signature (key registry), previous-link, the anchored copy, and that the CURRENT chains still contain every checkpointed head."""
        await self.ensure_schema()
        await self.ensure_key()
        rows = await self.db.fetchall("SELECT * FROM ei_checkpoints WHERE workspace_id=? ORDER BY checkpoint_seq", (ws,))
        problems: List[Dict[str, Any]] = []
        anchor = self.anchor
        desc = anchor.describe()
        if not rows:
            return {"status": "NO_CHECKPOINTS", "checkpoints": 0, "problems": [], "anchor": desc, "limitation": "no checkpoint exists yet: the custody chain is not pinned anywhere"}
        # the chains themselves
        cc = chain.verify(await self.db.fetchall("SELECT * FROM cg_custody WHERE workspace_id=? ORDER BY seq", (ws,)), "workspace_id", ws, chain.CUSTODY_HASHED)
        if not cc["ok"]:
            problems.append({"code": "CUSTODY_CHAIN_BROKEN", "detail": cc})
        prev_sha: Optional[str] = None
        expected_seq = 1
        anchored = 0
        for r in rows:
            n = r["checkpoint_seq"]
            if n != expected_seq:
                problems.append({"checkpoint_seq": n, "code": "CHECKPOINT_MISSING", "detail": f"expected checkpoint {expected_seq}, found {n}"})
            expected_seq = n + 1
            raw = r["body"].encode()
            if sha256(raw) != r["body_sha256"]:
                problems.append({"checkpoint_seq": n, "code": "CHECKPOINT_TAMPERED", "detail": "stored body does not match its recorded hash"})
                continue
            if r["prev_checkpoint_sha256"] != prev_sha:
                problems.append({"checkpoint_seq": n, "code": "CHECKPOINT_TAMPERED", "detail": "previous-checkpoint link is broken"})
            prev_sha = r["body_sha256"]
            ok, why = await self.verify_with_registry(r["key_id"], raw, r["signature"])
            if not ok:
                problems.append({"checkpoint_seq": n, "code": "SIGNATURE_INVALID", "detail": why})
            body = json.loads(raw)
            for kind, h in (("custody", body["heads"].get("custody")), ("validation", body["heads"].get("validation")), ("operations", body["heads"].get("operations"))):
                if h and await self._row_hash(kind, ws, None, h["seq"]) != h["hash"]:
                    problems.append({"checkpoint_seq": n, "code": "CHECKPOINT_MISMATCH", "detail": f"{kind} chain no longer contains the checkpointed entry at seq {h['seq']} (rewritten or truncated)"})
            for camp, h in (body["heads"].get("campaigns") or {}).items():
                if await self._row_hash("campaign", ws, camp, h["seq"]) != h["hash"]:
                    problems.append({"checkpoint_seq": n, "code": "CHECKPOINT_MISMATCH", "detail": f"campaign {camp} event chain no longer contains the checkpointed entry at seq {h['seq']}"})
            if r["anchor_status"] == "anchored" and r["anchor_ref"]:
                try:
                    doc = json.loads(anchor.get(r["anchor_ref"]))
                    if doc.get("body") != r["body"] or doc.get("signature") != r["signature"]:
                        problems.append({"checkpoint_seq": n, "code": "ANCHOR_MISMATCH", "detail": "the anchored copy differs from the database copy"})
                    else:
                        anchored += 1
                except AnchorError as exc:
                    problems.append({"checkpoint_seq": n, "code": "ANCHOR_MISMATCH", "detail": str(exc)})
                except ValueError:                                    # the anchored object is not a checkpoint document at all
                    problems.append({"checkpoint_seq": n, "code": "ANCHOR_MISMATCH", "detail": "the anchored object is not a valid checkpoint document"})
        if desc.get("configured"):
            try:                                              # a checkpoint present in the anchor but absent from the database was deleted locally
                have = {r["anchor_ref"] for r in rows if r["anchor_ref"]}
                for ref in anchor.list(f"checkpoints/{scope_tag(ws)}"):
                    if ref not in have:
                        problems.append({"code": "CHECKPOINT_MISSING", "detail": f"anchored checkpoint {ref} is not in the database"})
            except AnchorError as exc:
                problems.append({"code": "ANCHOR_MISMATCH", "detail": str(exc)})
        order = ["CHECKPOINT_MISMATCH", "CUSTODY_CHAIN_BROKEN", "SIGNATURE_INVALID", "CHECKPOINT_TAMPERED", "CHECKPOINT_MISSING", "ANCHOR_MISMATCH"]
        codes = {p["code"] for p in problems}
        status = next((c for c in order if c in codes), None)
        latest_anchored = rows[-1]["anchor_status"] == "anchored"
        if not status:
            status = "VERIFIED" if (anchored and latest_anchored) else "UNANCHORED"
        out = {"status": status, "checkpoints": len(rows), "anchored_checkpoints": anchored, "problems": problems[:50], "anchor": desc, "latest": self._out(rows[-1])}
        if status == "UNANCHORED":
            out["limitation"] = "checkpoints are signed and chained in the database only; without an external anchor a party that controls the database and the signing key can forge a consistent history"
        elif status == "VERIFIED" and not desc.get("independent"):
            out["limitation"] = "the anchor is not marked independent of this host"
        return out
