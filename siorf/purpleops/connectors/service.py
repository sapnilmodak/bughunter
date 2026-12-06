"""Connector registry. Credentials are encrypted with the platform's credential key (CREDENTIAL_ENCRYPTION_KEY, Fernet) before storage and are never returned or logged. A connector is "healthy" only
after a real request succeeded; configuring one proves nothing."""
from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.base import PXBase
from siorf.purpleops.connectors.adapters import ADAPTERS, COMPATIBILITY, NOT_IMPLEMENTED, ConnectorError
from siorf.purpleops.metrics import PMET
from siorf.utils.credential_crypto import CredentialEncryptionError, decrypt_credential, encrypt_credential

STATUS_FOR = {"auth": 502, "blocked": 422, "rate_limited": 429, "unreachable": 502, "invalid": 422, "error": 502}
HEALTH_FOR = {"auth": "unreachable", "blocked": "unreachable", "unreachable": "unreachable", "rate_limited": "degraded", "error": "degraded"}
MAX_PAGES = 20


class ConnectorService(PXBase):
    def __init__(self, db: Any, telemetry: Any, controls: Any, adapters: Optional[Dict[str, Any]] = None, **kw: Any):
        super().__init__(db, **kw)
        self.telemetry, self.controls = telemetry, controls
        self.adapters = adapters or ADAPTERS

    @staticmethod
    def compatibility() -> Dict[str, Any]:
        return {"adapters": COMPATIBILITY, "not_implemented": NOT_IMPLEMENTED, "note": "'verified' means run against the named system; it says nothing about other versions"}

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k not in ("workspace_id", "secrets_enc")}
        out["config"], out["cursor"] = self.jl(r["config"], {}), self.jl(r["cursor"], None)
        out["enabled"] = bool(r["enabled"])
        out["secrets_set"] = self.jl(r["secret_names"], [])
        del out["secret_names"]
        out["compatibility"] = COMPATIBILITY.get(r["kind"], {}).get("status", "unverified")
        return out

    def _encrypt(self, adapter: Any, secrets: Dict[str, str]) -> tuple:
        bad = set(secrets) - set(adapter.SECRETS)
        if bad or any(not isinstance(v, str) or not v or len(v) > 8000 for v in secrets.values()):
            raise _err(f"secrets may only contain non-empty {list(adapter.SECRETS)}", 422)
        try:
            return encrypt_credential(json.dumps(secrets, sort_keys=True)) if secrets else None, self.js(sorted(secrets))
        except CredentialEncryptionError as exc:
            raise _err(f"credentials cannot be stored: {exc}", 503)

    async def row(self, ws: str, connector_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_connectors WHERE workspace_id=? AND connector_id=?", (ws, connector_id))
        if not r:
            raise _err("connector not found", 404)
        return r

    async def _log(self, ws: str, cid: str, op: str, outcome: str, detail: str, actor: str) -> None:
        await self.db.execute("INSERT INTO px_connector_log (log_id,workspace_id,connector_id,operation,outcome,detail,actor,occurred_at) VALUES (?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, cid, op, outcome, detail[:500], actor, self._now()))

    async def create(self, ws: str, actor: Actor, name: str, kind: str, config: Dict[str, Any], secrets: Dict[str, str], control_id: Optional[str] = None, record_format: str = "ecs") -> Dict[str, Any]:
        await self.ensure_schema()
        if kind not in self.adapters:
            reason = NOT_IMPLEMENTED.get(kind, "unknown connector kind")
            raise _err(f"connector kind '{kind}' is not available: {reason}", 422)
        name = (name or "").strip()
        if not name or len(name) > 120:
            raise _err("name is required (max 120 characters)", 422)
        adapter = self.adapters[kind]
        try:
            cfg = adapter.validate_config(config or {})
        except ConnectorError as exc:
            raise _err(str(exc), 422)
        enc, names = self._encrypt(adapter, secrets or {})
        if control_id:
            await self.controls.row(ws, control_id)
        cid, now = str(uuid.uuid4()), self._now()
        if await self.db.fetchone("SELECT 1 AS x FROM px_connectors WHERE workspace_id=? AND name=?", (ws, name)):
            raise _err("a connector with this name already exists", 409)
        source = await self.telemetry.create_source(ws, actor, f"connector:{name}", record_format, control_id=control_id, push=False)
        await self.db.execute("INSERT INTO px_connectors (connector_id,workspace_id,control_id,source_id,name,kind,config,secrets_enc,secret_names,enabled,health_status,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (cid, ws, control_id, source["source_id"], name, kind, self.js(cfg), enc, names, 1, "unknown", actor.user_id, now, now))
        if control_id:
            await self.db.execute("UPDATE px_controls SET integration_status=CASE WHEN integration_status='not_integrated' THEN 'configured' ELSE integration_status END WHERE workspace_id=? AND control_id=?", (ws, control_id))
        await self._log(ws, cid, "create", "ok", kind, actor.user_id)
        return await self.get(ws, cid)

    async def get(self, ws: str, connector_id: str) -> Dict[str, Any]:
        out = self._out(await self.row(ws, connector_id))
        out["log"] = await self.db.fetchall("SELECT operation, outcome, detail, actor, occurred_at FROM px_connector_log WHERE workspace_id=? AND connector_id=? ORDER BY occurred_at DESC LIMIT 50", (ws, connector_id))
        return out

    async def list(self, ws: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        rows = await self.db.fetchall(f"SELECT * FROM px_connectors WHERE workspace_id=? ORDER BY name LIMIT {limit} OFFSET {offset}", (ws,))
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_connectors WHERE workspace_id=?", (ws,)))["n"]
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def update(self, ws: str, actor: Actor, connector_id: str, row_version: int, config: Optional[Dict[str, Any]] = None, secrets: Optional[Dict[str, str]] = None, enabled: Optional[bool] = None) -> Dict[str, Any]:
        """New secrets replace the whole stored set. Changing base_url requires entering the secrets again, so stored credentials cannot be redirected to another host."""
        r = await self.row(ws, connector_id)
        adapter = self.adapters[r["kind"]]
        sets: Dict[str, Any] = {}
        old = self.jl(r["config"], {})
        if config is not None:
            try:
                cfg = adapter.validate_config(config)
            except ConnectorError as exc:
                raise _err(str(exc), 422)
            moved = cfg["base_url"] != old.get("base_url") or cfg.get("ca_pem") != old.get("ca_pem")
            if moved and r["secrets_enc"] and secrets is None:
                raise _err("changing the address or CA certificate requires entering the credentials again", 422)
            sets.update(config=self.js(cfg), health_status="unknown", health_detail=None, cursor=None)
        if secrets is not None:
            sets["secrets_enc"], sets["secret_names"] = self._encrypt(adapter, secrets)
            sets.update(secret_rotated_at=self._now(), health_status="unknown")
        if enabled is not None:
            sets["enabled"] = 1 if enabled else 0
        if not sets:
            raise _err("nothing to update", 422)
        sets["updated_at"] = self._now()
        res = await self.db.execute(f"UPDATE px_connectors SET {', '.join(k + '=?' for k in sets)}, row_version=row_version+1 WHERE workspace_id=? AND connector_id=? AND row_version=?", (*sets.values(), ws, connector_id, row_version))
        if res.rowcount != 1:
            raise _err("the connector was changed by someone else; reload it", 409)
        await self._log(ws, connector_id, "update", "ok", ", ".join(sorted(k for k in sets if k != "secrets_enc")), actor.user_id)
        return await self.get(ws, connector_id)

    def _adapter(self, r: Dict[str, Any]):
        if not r["enabled"]:
            raise _err("the connector is disabled", 409)
        try:
            secrets = json.loads(decrypt_credential(r["secrets_enc"])) if r["secrets_enc"] else {}
        except (CredentialEncryptionError, ValueError):
            raise _err("stored credentials cannot be decrypted with the configured key; enter them again", 503)
        try:
            return self.adapters[r["kind"]](self.jl(r["config"], {}), secrets)
        except ConnectorError as exc:
            raise _err(str(exc), STATUS_FOR[exc.kind])

    async def _call(self, ws: str, actor: str, r: Dict[str, Any], op: str, fn):
        try:
            result = await fn(self._adapter(r))
        except ConnectorError as exc:
            PMET.inc("connector", r["kind"], exc.kind)
            await self._log(ws, r["connector_id"], op, exc.kind, str(exc), actor)
            if exc.kind in HEALTH_FOR:
                await self._health(ws, r, HEALTH_FOR[exc.kind], str(exc))
            raise _err(str(exc), STATUS_FOR[exc.kind])
        PMET.inc("connector", r["kind"], "ok")
        return result

    async def _health(self, ws: str, r: Dict[str, Any], status: str, detail: str) -> None:
        await self.db.execute("UPDATE px_connectors SET health_status=?, health_detail=?, health_checked_at=? WHERE connector_id=?", (status, detail[:500], self._now(), r["connector_id"]))
        if r["control_id"]:
            await self.controls.record_health(ws, r["control_id"], status, detail, f"connector {r['name']}")
        n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_connectors WHERE health_status='healthy' AND enabled=1"))["n"]
        PMET.set("connector_up", n)

    async def test(self, ws: str, actor: Actor, connector_id: str) -> Dict[str, Any]:
        r = await self.row(ws, connector_id)

        async def run(a):
            info = await a.discover()
            status, detail = await a.health()
            return info, status, detail
        info, status, detail = await self._call(ws, actor.user_id, r, "test", run)
        await self._health(ws, r, status, detail)
        await self.db.execute("UPDATE px_connectors SET capabilities=? WHERE connector_id=?", (self.js(info), connector_id))
        if r["control_id"] and status == "healthy":
            await self.db.execute("UPDATE px_controls SET integration_status=CASE WHEN integration_status='receiving' THEN 'receiving' ELSE 'verified' END, product_version=COALESCE(product_version, ?) WHERE workspace_id=? AND control_id=?",
                                  (info.get("version"), ws, r["control_id"]))
        await self._log(ws, connector_id, "test", status, detail, actor.user_id)
        return {"connector_id": connector_id, "health": status, "detail": detail, **info}

    async def health(self, ws: str, connector_id: str) -> Dict[str, Any]:
        r = await self.row(ws, connector_id)
        return {"connector_id": connector_id, "health_status": r["health_status"], "health_detail": r["health_detail"], "checked_at": r["health_checked_at"], "last_sync_at": r["last_sync_at"], "note": "result of the last real check; run a test to refresh"}

    async def query(self, ws: str, actor: Actor, connector_id: str, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        """Read-only search for inspection. Results are redacted and not stored."""
        from siorf.purpleops.telemetry.redact import redact
        r = await self.row(ws, connector_id)
        res = await self._call(ws, actor.user_id, r, "query", lambda a: a.search(query, since, until, size, after))
        res["records"] = redact(res["records"])[0]
        await self._log(ws, connector_id, "query", "ok", f"{len(res['records'])} records; query: {(query or '*')[:300]}", actor.user_id)
        return res

    async def validate_query(self, ws: str, actor: Actor, connector_id: str, query: str, language: str = "lucene", schema: Optional[List[str]] = None) -> Dict[str, Any]:
        """`lucene`/`esql`/`eql` against a connector whose adapter declares that language (`adapter.languages`) are actually EXECUTED read-only against that connector (see the adapters'
        `validate_query`/`validate_language`). `spl` and `kql`, and `esql`/`eql` against a connector that does not execute them, fall back to the pure syntax/field-compatibility checkers in
        `siorf.purpleops.querylang` -- those never contact the connector at all; the connector_id only scopes who may call this and (optionally) is not otherwise used for that path."""
        r = await self.row(ws, connector_id)
        adapter = self.adapters[r["kind"]]
        if language in getattr(adapter, "languages", ()):
            return await self._call(ws, actor.user_id, r, "validate_query", lambda a: a.validate_language(language, query) if language != "lucene" else a.validate_query(query))
        from siorf.purpleops.querylang import LANGUAGES as QUERYLANG_LANGUAGES
        from siorf.purpleops.querylang import validate as querylang_validate
        if language in QUERYLANG_LANGUAGES:
            out = querylang_validate(language, query, schema)
            detail = f"{language} syntax check only (not executed by this connector): " + ("; ".join(out["errors"])[:300] or "parses")
            await self._log(ws, connector_id, "validate_query", "ok" if out["valid"] else "invalid", detail, actor.user_id)
            return out
        raise _err(f"a {r['kind']} connector cannot validate {language} queries", 422)

    async def count_matches(self, ws: str, actor: Actor, connector_id: str, language: str, query: str, since: float, until: float) -> int:
        r = await self.row(ws, connector_id)
        if language not in getattr(self.adapters[r["kind"]], "languages", ()):
            raise _err(f"a {r['kind']} connector cannot run {language} queries", 422)
        n = await self._call(ws, actor.user_id, r, "test_query", lambda a: a.count_matches(language, query, since, until))
        await self._log(ws, connector_id, "test_query", "ok", f"{language}: {n} matches; {query[:300]}", actor.user_id)
        return n

    async def fields(self, ws: str, actor: Actor, connector_id: str, names: List[str]) -> Dict[str, Any]:
        r = await self.row(ws, connector_id)
        if not hasattr(self.adapters[r["kind"]], "fields"):
            raise _err("this connector cannot report fields", 422)
        return await self._call(ws, actor.user_id, r, "fields", lambda a: a.fields(names))

    async def sync(self, ws: str, actor: Actor, connector_id: str, since: Optional[float] = None, until: Optional[float] = None) -> Dict[str, Any]:
        """Incremental pull into the connector's telemetry source. Each page is committed before the cursor moves; overlap is absorbed by de-duplication. The window starts a few minutes before the last
        sync so late-arriving events are picked up."""
        r = await self.row(ws, connector_id)
        source = await self.telemetry.source_row(ws, r["source_id"])
        now = self._now()
        cur = self.jl(r["cursor"], {}) or {}
        until = until or now
        since = since if since is not None else max(until - 30 * 86400, (cur.get("until") or until - 86400) - 900)
        after, totals, pages = None, {"received": 0, "accepted": 0, "duplicates": 0, "rejected": 0}, 0
        complete = False
        while pages < MAX_PAGES:
            res = await self._call(ws, actor.user_id, r, "sync", lambda a: a.search(None, since, until, 200, after))
            pages += 1
            if res["records"]:
                out = await self.telemetry.ingest(source, res["records"], enforce_budget=False)
                for k in totals:
                    totals[k] += out[k]
            if res.get("timed_out"):
                break
            after = res.get("next")
            if after is None:
                complete = True
                break
        if complete:
            await self.db.execute("UPDATE px_connectors SET cursor=?, last_sync_at=? WHERE connector_id=?", (self.js({"until": until}), now, connector_id))
        await self._health(ws, r, "healthy", "sync read the source")
        await self._log(ws, connector_id, "sync", "ok" if complete else "partial", self.js(totals), actor.user_id)
        return {"connector_id": connector_id, "since": since, "until": until, "pages": pages, "complete": complete, **totals,
                **({} if complete else {"note": "not everything in the window was read (page limit or source timeout); the cursor was not advanced, narrow the window"})}
