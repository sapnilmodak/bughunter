"""AttackIntelligenceService: versioned ATT&CK datasets. ATT&CK is global reference data (not tenant data); only a platform administrator may synchronize it.

A dataset becomes visible only after every row is stored and the stored counts equal the parsed counts; then it replaces the previous active version, which is kept (history). A failed import never
touches the active dataset."""
from __future__ import annotations

import hashlib
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.attack.source import SourceError, default_source
from siorf.purpleops.attack.stix import DOMAINS, AttackFormatError, ParsedDataset, parse_bundle
from siorf.purpleops.base import PXBase

STALE_IMPORT_SECONDS = 3600
CHUNK = 2000


def version_key(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


class AttackIntelligenceService(PXBase):
    def __init__(self, db: Any, source: Any = None, **kw: Any):
        super().__init__(db, **kw)
        self.source = source or default_source()

    # ------------------------------------------------------------------ synchronization
    async def sync(self, actor: Actor, domain: str = "enterprise-attack", version: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if not actor.admin:
            raise _err("only a platform administrator can synchronize ATT&CK datasets", 403)
        if domain not in DOMAINS:
            raise _err(f"domain must be one of {list(DOMAINS)}", 422)
        started = self._now()

        async def log(outcome: str, detail: str, dataset_id: Optional[str] = None, v: Optional[str] = version) -> None:
            await self.db.execute("INSERT INTO px_attack_sync_log (log_id,domain,requested_version,outcome,detail,dataset_id,actor,started_at,finished_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), domain, v, outcome, detail[:500], dataset_id, actor.user_id, started, self._now()))
        try:
            entries = await self.source.versions(domain)
        except SourceError as exc:
            await log("failed", str(exc))
            raise _err(f"cannot read the ATT&CK index: {exc}", 502)
        if version:
            entry = next((e for e in entries if e["version"] == version), None)
            if not entry:
                raise _err(f"version {version} is not published for {domain}", 404)
        else:
            entry = max(entries, key=lambda e: version_key(e["version"]))
        v = entry["version"]
        active = await self._active(domain)
        if active and active["version"] == v and entry.get("modified") and active["source_modified"] == entry.get("modified"):
            await log("unchanged", "the active dataset already has this version and modification time", active["dataset_id"], v)
            return {"outcome": "unchanged", "dataset": self._ds_out(active)}
        try:
            raw = await self.source.fetch(domain, entry)
            parsed = parse_bundle(raw, domain, v)
        except (SourceError, AttackFormatError) as exc:
            await log("failed", str(exc), None, v)
            raise _err(f"ATT&CK {domain} {v} was not imported: {exc}", 502 if isinstance(exc, SourceError) else 422)
        sha = hashlib.sha256(raw).hexdigest()
        same = await self.db.fetchone("SELECT * FROM px_attack_datasets WHERE domain=? AND version=? AND sha256=?", (domain, v, sha))
        if same:
            if same["status"] in ("active", "superseded"):
                if same["status"] == "superseded":                       # an operator re-selects an older, already stored version
                    await self._activate(domain, same["dataset_id"])
                    await log("reactivated", "stored version made active again", same["dataset_id"], v)
                    return {"outcome": "reactivated", "dataset": await self.dataset(same["dataset_id"])}
                await self.db.execute("UPDATE px_attack_datasets SET source_modified=? WHERE dataset_id=?", (entry.get("modified"), same["dataset_id"]))
                await log("unchanged", "identical content is already active", same["dataset_id"], v)
                return {"outcome": "unchanged", "dataset": self._ds_out(same)}
            if same["status"] == "importing" and self._now() - same["fetched_at"] < STALE_IMPORT_SECONDS:
                raise _err("this dataset is being imported right now", 409)
            await self._purge(same["dataset_id"], drop_row=True)
        did = str(uuid.uuid4())
        try:
            await self.db.execute("INSERT INTO px_attack_datasets (dataset_id,domain,version,source_url,source_modified,sha256,size_bytes,status,stats,imported_by,fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                  (did, domain, v, entry["url"], entry.get("modified"), sha, len(raw), "importing", self.js(parsed.stats), actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("this dataset is being imported right now", 409)
            raise
        try:
            await self._store(did, parsed)
            await self._activate(domain, did)
        except Exception as exc:
            await self._purge(did, drop_row=False)
            await self.db.execute("UPDATE px_attack_datasets SET status='failed', error=? WHERE dataset_id=?", (f"{type(exc).__name__}: {str(exc)[:300]}", did))
            await log("failed", f"storage failed: {type(exc).__name__}", did, v)
            raise _err(f"ATT&CK {domain} {v} could not be stored ({type(exc).__name__}); the previous dataset stays active", 500)
        await log("imported", f"{parsed.stats['techniques']} techniques, {parsed.stats['subtechniques']} sub-techniques", did, v)
        return {"outcome": "imported", "dataset": await self.dataset(did), "previous_version": active["version"] if active else None}

    async def _store(self, did: str, p: ParsedDataset) -> None:
        objs = [(did, o["stix_id"], o["obj_type"], o["external_id"], o["name"], o["description"], o["url"], int(o["revoked"]), int(o["deprecated"]), int(o["is_subtechnique"]), o["parent_external_id"],
                 "|" + "|".join(o["tactics"]) + "|" if o["tactics"] else None, "|" + "|".join(o["platforms"]) + "|" if o["platforms"] else None, self.js(o["data"]), o["created"], o["modified"]) for o in p.objects]
        rels = [(did, r["stix_id"], r["relationship_type"], r["source_ref"], r["target_ref"], r["description"], self.js(r["references"]), int(r["revoked"])) for r in p.relationships]
        for i in range(0, len(objs), CHUNK):
            await self.bulk_insert("INSERT INTO px_attack_objects (dataset_id,stix_id,obj_type,external_id,name,description,url,revoked,deprecated,is_subtechnique,parent_external_id,tactics,platforms,data,created,modified) "
                                   "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", objs[i:i + CHUNK])
        for i in range(0, len(rels), CHUNK):
            await self.bulk_insert("INSERT INTO px_attack_relationships (dataset_id,stix_id,relationship_type,source_ref,target_ref,description,reference_data,revoked) VALUES (?,?,?,?,?,?,?,?)", rels[i:i + CHUNK])
        n_o = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_attack_objects WHERE dataset_id=?", (did,)))["n"]
        n_r = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_attack_relationships WHERE dataset_id=?", (did,)))["n"]
        if n_o != len(objs) or n_r != len(rels):
            raise RuntimeError(f"stored {n_o}/{len(objs)} objects and {n_r}/{len(rels)} relationships")

    async def _activate(self, domain: str, did: str) -> None:
        prev = await self._active(domain)
        if prev and prev["dataset_id"] != did:
            await self.db.execute("UPDATE px_attack_datasets SET status='superseded' WHERE dataset_id=?", (prev["dataset_id"],))
        try:
            await self.db.execute("UPDATE px_attack_datasets SET status='active', activated_at=? WHERE dataset_id=?", (self._now(), did))
        except Exception:
            if prev:
                await self.db.execute("UPDATE px_attack_datasets SET status='active' WHERE dataset_id=?", (prev["dataset_id"],))
            raise

    async def _purge(self, did: str, drop_row: bool) -> None:
        await self.db.execute("DELETE FROM px_attack_objects WHERE dataset_id=?", (did,))
        await self.db.execute("DELETE FROM px_attack_relationships WHERE dataset_id=?", (did,))
        if drop_row:
            await self.db.execute("DELETE FROM px_attack_datasets WHERE dataset_id=?", (did,))

    # ------------------------------------------------------------------ datasets
    async def _active(self, domain: str) -> Optional[Dict[str, Any]]:
        return await self.db.fetchone("SELECT * FROM px_attack_datasets WHERE domain=? AND status='active'", (domain,))

    def _ds_out(self, d: Dict[str, Any]) -> Dict[str, Any]:
        return {k: d[k] for k in ("dataset_id", "domain", "version", "source_url", "source_modified", "sha256", "size_bytes", "status", "error", "imported_by", "fetched_at", "activated_at")} | {"stats": self.jl(d["stats"], {})}

    async def dataset(self, dataset_id: str) -> Dict[str, Any]:
        d = await self.db.fetchone("SELECT * FROM px_attack_datasets WHERE dataset_id=?", (dataset_id,))
        if not d:
            raise _err("dataset not found", 404)
        return self._ds_out(d)

    async def datasets(self, domain: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        q, p = "SELECT * FROM px_attack_datasets", ()
        if domain:
            q, p = q + " WHERE domain=?", (domain,)
        rows = await self.db.fetchall(q + " ORDER BY domain, fetched_at DESC", p)
        log = await self.db.fetchall("SELECT domain,requested_version,outcome,detail,actor,started_at,finished_at FROM px_attack_sync_log ORDER BY started_at DESC LIMIT 20")
        return {"items": [self._ds_out(r) for r in rows], "recent_syncs": log, "domains": list(DOMAINS)}

    async def resolve_dataset(self, domain: str, version: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if domain not in DOMAINS:
            raise _err(f"domain must be one of {list(DOMAINS)}", 422)
        if version:
            d = await self.db.fetchone("SELECT * FROM px_attack_datasets WHERE domain=? AND version=? AND status IN ('active','superseded') ORDER BY fetched_at DESC LIMIT 1", (domain, version))
        else:
            d = await self._active(domain)
        if not d:
            raise _err(f"no ATT&CK dataset {'version ' + version + ' ' if version else ''}is loaded for {domain}; an administrator must synchronize it", 404)
        return d

    # ------------------------------------------------------------------ queries
    def _obj_out(self, r: Dict[str, Any], full: bool = False) -> Dict[str, Any]:
        out = {"stix_id": r["stix_id"], "type": r["obj_type"], "id": r["external_id"], "name": r["name"], "url": r["url"], "revoked": bool(r["revoked"]), "deprecated": bool(r["deprecated"]),
               "is_subtechnique": bool(r["is_subtechnique"]), "parent_id": r["parent_external_id"], "tactics": [t for t in (r["tactics"] or "").split("|") if t], "platforms": [t for t in (r["platforms"] or "").split("|") if t]}
        if full:
            out["description"] = r["description"]
            out["data"] = self.jl(r["data"], {})
            out["created"], out["modified"] = r["created"], r["modified"]
        return out

    async def tactics(self, domain: str = "enterprise-attack", version: Optional[str] = None) -> Dict[str, Any]:
        d = await self.resolve_dataset(domain, version)
        did = d["dataset_id"]
        rows = await self.db.fetchall("SELECT * FROM px_attack_objects WHERE dataset_id=? AND obj_type IN ('x-mitre-tactic','x-mitre-matrix') AND revoked=0", (did,))
        order: List[str] = []
        for m in sorted((r for r in rows if r["obj_type"] == "x-mitre-matrix" and not r["deprecated"]), key=lambda r: r["name"] or ""):
            order += [ref for ref in self.jl(m["data"], {}).get("tactic_refs", []) if ref not in order]
        tacs = [r for r in rows if r["obj_type"] == "x-mitre-tactic"]
        tacs.sort(key=lambda r: (order.index(r["stix_id"]) if r["stix_id"] in order else len(order), r["external_id"] or ""))
        out = []
        for r in tacs:
            sn = self.jl(r["data"], {}).get("shortname")
            n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_attack_objects WHERE dataset_id=? AND obj_type='attack-pattern' AND revoked=0 AND deprecated=0 AND tactics LIKE ?", (did, f"%|{sn}|%")))["n"]
            out.append({**self._obj_out(r, True), "shortname": sn, "technique_count": n})
        return {"domain": domain, "version": d["version"], "items": out}

    async def techniques(self, domain: str = "enterprise-attack", version: Optional[str] = None, q: Optional[str] = None, tactic: Optional[str] = None, platform: Optional[str] = None,
                         subtechniques: Optional[bool] = None, include_inactive: bool = False, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        d = await self.resolve_dataset(domain, version)
        where, p = "dataset_id=? AND obj_type='attack-pattern'", [d["dataset_id"]]
        if not include_inactive:
            where += " AND revoked=0 AND deprecated=0"
        if q:
            like = "%" + q[:100].lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where += " AND (LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(external_id) LIKE ? ESCAPE '\\')"
            p += [like, like]
        for col, val in (("tactics", tactic), ("platforms", platform)):
            if val:
                if "|" in val or "%" in val or "_" in val:
                    raise _err(f"invalid {col[:-1]} filter", 422)
                where += f" AND {col} LIKE ?"
                p.append(f"%|{val[:60]}|%")
        if subtechniques is not None:
            where += " AND is_subtechnique=?"
            p.append(int(subtechniques))
        limit, offset = self.page(limit, offset, 2000)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_attack_objects WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_attack_objects WHERE {where} ORDER BY external_id LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"domain": domain, "version": d["version"], "items": [self._obj_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def technique_row(self, did: str, technique_id: str) -> Optional[Dict[str, Any]]:
        rows = await self.db.fetchall("SELECT * FROM px_attack_objects WHERE dataset_id=? AND external_id=? AND obj_type='attack-pattern'", (did, technique_id))
        rows.sort(key=lambda r: (r["revoked"], r["deprecated"]))
        return rows[0] if rows else None

    async def technique_status(self, domain: str, technique_id: str, version: Optional[str] = None) -> Dict[str, Any]:
        d = await self.resolve_dataset(domain, version)
        r = await self.technique_row(d["dataset_id"], technique_id)
        if not r:
            return {"status": "unknown", "version": d["version"]}
        if r["revoked"]:
            by = await self._related(d["dataset_id"], r["stix_id"], "revoked-by", outgoing=True, include_revoked=True)
            return {"status": "revoked", "version": d["version"], "revoked_by": [x["object"]["id"] for x in by], "name": r["name"]}
        return {"status": "deprecated" if r["deprecated"] else "active", "version": d["version"], "name": r["name"]}

    async def _related(self, did: str, stix_id: str, rel: str, outgoing: bool, obj_types: Optional[tuple] = None, include_revoked: bool = False) -> List[Dict[str, Any]]:
        mine, other = ("source_ref", "target_ref") if outgoing else ("target_ref", "source_ref")
        q = (f"SELECT o.*, r.description AS rel_description, r.reference_data AS rel_refs FROM px_attack_relationships r JOIN px_attack_objects o ON o.dataset_id=r.dataset_id AND o.stix_id=r.{other} "
             f"WHERE r.dataset_id=? AND r.{mine}=? AND r.relationship_type=?")
        p: List[Any] = [did, stix_id, rel]
        if not include_revoked:
            q += " AND r.revoked=0 AND o.revoked=0 AND o.deprecated=0"
        if obj_types:
            q += f" AND o.obj_type IN ({','.join('?' for _ in obj_types)})"
            p += list(obj_types)
        rows = await self.db.fetchall(q + " ORDER BY o.external_id, o.name", tuple(p))
        return [{"object": self._obj_out(r), "stix_id": r["stix_id"], "description": r["rel_description"], "references": self.jl(r["rel_refs"], []), "data": self.jl(r["data"], {}), "object_description": r["description"]} for r in rows]

    async def _objects(self, did: str, ids: List[str]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        ids = list(dict.fromkeys(i for i in ids if i))
        for i in range(0, len(ids), 400):
            part = ids[i:i + 400]
            for r in await self.db.fetchall(f"SELECT * FROM px_attack_objects WHERE dataset_id=? AND stix_id IN ({','.join('?' for _ in part)})", (did, *part)):
                out[r["stix_id"]] = r
        return out

    async def detection_guidance(self, did: str, technique_stix_id: str) -> List[Dict[str, Any]]:
        """Detection strategies -> analytics -> log sources / data components, exactly as published."""
        strategies = await self._related(did, technique_stix_id, "detects", outgoing=False, obj_types=("x-mitre-detection-strategy",))
        refs = [a for s in strategies for a in s["data"].get("analytic_refs", [])]
        analytics = await self._objects(did, refs)
        comps = await self._objects(did, [ls.get("data_component_ref") for a in analytics.values() for ls in self.jl(a["data"], {}).get("log_sources", [])])
        out = []
        for s in strategies:
            items = []
            for ref in s["data"].get("analytic_refs", []):
                a = analytics.get(ref)
                if not a or a["revoked"] or a["deprecated"]:
                    continue
                data = self.jl(a["data"], {})
                items.append({"id": a["external_id"], "name": a["name"], "description": a["description"], "platforms": [x for x in (a["platforms"] or "").split("|") if x],
                              "log_sources": [{"name": ls.get("name"), "channel": ls.get("channel"), "data_component": (comps.get(ls.get("data_component_ref") or "") or {}).get("name")} for ls in data.get("log_sources", [])],
                              "mutable_elements": data.get("mutable_elements", [])})
            out.append({"id": s["object"]["id"], "name": s["object"]["name"], "url": s["object"]["url"], "analytics": items})
        return out

    async def technique(self, technique_id: str, domain: str = "enterprise-attack", version: Optional[str] = None) -> Dict[str, Any]:
        d = await self.resolve_dataset(domain, version)
        did = d["dataset_id"]
        r = await self.technique_row(did, technique_id)
        if not r:
            raise _err(f"technique {technique_id} is not in {domain} {d['version']}", 404)
        sid = r["stix_id"]
        out = self._obj_out(r, True)
        slim = lambda xs: [{**x["object"], "relationship_description": x["description"], "references": x["references"]} for x in xs]  # noqa: E731
        subs = await self.db.fetchall("SELECT * FROM px_attack_objects WHERE dataset_id=? AND parent_external_id=? AND revoked=0 AND deprecated=0 ORDER BY external_id", (did, technique_id))
        legacy = await self._related(did, sid, "detects", outgoing=False, obj_types=("x-mitre-data-component",))
        revoked_by = await self._related(did, sid, "revoked-by", outgoing=True, include_revoked=True)
        return {"domain": domain, "version": d["version"], "technique": out, "subtechniques": [self._obj_out(s) for s in subs],
                "mitigations": slim(await self._related(did, sid, "mitigates", outgoing=False, obj_types=("course-of-action",))),
                "groups": slim(await self._related(did, sid, "uses", outgoing=False, obj_types=("intrusion-set",))),
                "software": slim(await self._related(did, sid, "uses", outgoing=False, obj_types=("malware", "tool"))),
                "campaigns": slim(await self._related(did, sid, "uses", outgoing=False, obj_types=("campaign",))),
                "detection_strategies": await self.detection_guidance(did, sid),
                "data_components": slim(legacy),                              # pre-v18 datasets publish detects relationships from data components
                "revoked_by": [x["object"]["id"] for x in revoked_by]}

    async def entities(self, obj_type: str, domain: str = "enterprise-attack", version: Optional[str] = None, q: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        if obj_type not in ("intrusion-set", "campaign", "malware", "tool", "course-of-action"):
            raise _err("unsupported object type", 422)
        d = await self.resolve_dataset(domain, version)
        where, p = "dataset_id=? AND obj_type=? AND revoked=0 AND deprecated=0", [d["dataset_id"], obj_type]
        if q:
            where += " AND (LOWER(name) LIKE ? OR LOWER(external_id) LIKE ? OR LOWER(data) LIKE ?)"
            p += [f"%{q[:100].lower()}%"] * 3
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_attack_objects WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_attack_objects WHERE {where} ORDER BY name LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"domain": domain, "version": d["version"], "items": [{**self._obj_out(r), "aliases": self.jl(r["data"], {}).get("aliases", [])} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def entity(self, external_id: str, domain: str = "enterprise-attack", version: Optional[str] = None) -> Dict[str, Any]:
        d = await self.resolve_dataset(domain, version)
        r = await self.db.fetchone("SELECT * FROM px_attack_objects WHERE dataset_id=? AND external_id=? AND obj_type IN ('intrusion-set','campaign','malware','tool') ORDER BY revoked, deprecated LIMIT 1", (d["dataset_id"], external_id))
        if not r:
            raise _err(f"{external_id} is not in {domain} {d['version']}", 404)
        uses = await self._related(d["dataset_id"], r["stix_id"], "uses", outgoing=True, obj_types=("attack-pattern",))
        return {"domain": domain, "version": d["version"], "object": self._obj_out(r, True), "techniques": [{**x["object"], "relationship_description": x["description"], "references": x["references"]} for x in uses]}

    async def diff(self, domain: str, from_version: str, to_version: str) -> Dict[str, Any]:
        a, b = await self.resolve_dataset(domain, from_version), await self.resolve_dataset(domain, to_version)

        async def load(did: str) -> Dict[str, Dict[str, Any]]:
            rows = await self.db.fetchall("SELECT external_id,name,revoked,deprecated,tactics,modified FROM px_attack_objects WHERE dataset_id=? AND obj_type='attack-pattern' AND external_id IS NOT NULL", (did,))
            rows.sort(key=lambda r: (not r["revoked"], not r["deprecated"]))       # a live object wins over a revoked one with the same id
            return {r["external_id"]: r for r in rows}
        x, y = await load(a["dataset_id"]), await load(b["dataset_id"])
        live = lambda r: not (r["revoked"] or r["deprecated"])                     # noqa: E731
        item = lambda i, r: {"id": i, "name": r["name"]}                           # noqa: E731
        return {"domain": domain, "from": from_version, "to": to_version,
                "added": [item(i, r) for i, r in sorted(y.items()) if live(r) and i not in x],
                "newly_revoked": [item(i, r) for i, r in sorted(y.items()) if r["revoked"] and i in x and not x[i]["revoked"]],
                "newly_deprecated": [item(i, r) for i, r in sorted(y.items()) if r["deprecated"] and not r["revoked"] and i in x and not x[i]["deprecated"]],
                "removed": [item(i, r) for i, r in sorted(x.items()) if i not in y],
                "renamed": [{"id": i, "from": x[i]["name"], "to": r["name"]} for i, r in sorted(y.items()) if i in x and live(r) and x[i]["name"] != r["name"]],
                "tactics_changed": [{"id": i, "from": [t for t in (x[i]["tactics"] or "").split("|") if t], "to": [t for t in (r["tactics"] or "").split("|") if t]}
                                    for i, r in sorted(y.items()) if i in x and live(r) and live(x[i]) and x[i]["tactics"] != r["tactics"]]}
