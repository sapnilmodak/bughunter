"""
Mutation corpus workbench: per-user corpora stored in the database (SQLite or PostgreSQL).

Every statement is scoped by owner_id. Nothing is read from or written to a caller-chosen path,
and nothing here contacts a target or runs a command. Tables are created on demand.
"""

import asyncio
import base64
import binascii
import io
import json
import secrets
import time
import uuid
import zipfile
from typing import Any, Dict, List, Optional, Sequence

from siorf.attack_engine.advanced_fuzzer import OPERATORS, AdvancedFuzzer
from siorf.core import limitless_engine as bounds
from siorf.core.limitless_engine import MutationSession

MAX_CORPORA_PER_USER = 20
MAX_ITEMS_PER_CORPUS = 5000
MAX_BYTES_PER_USER = 10_000_000
MAX_SEEDS_PER_REQUEST = 100
MAX_SEEDS_PER_RUN = 200
MAX_DICTIONARY_TOKENS = 100
MAX_TOKEN_BYTES = 128
MAX_NAME_LENGTH = 100
RUNS_KEPT = 50
MAX_RNG_SEED = 2**31 - 1
PREVIEW_BYTES = 160
_INSERT_BATCH = 50

_TS = "DOUBLE PRECISION"
SCHEMA = (
    f"""CREATE TABLE IF NOT EXISTS mutation_corpora (
        corpus_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL,
        created_at {_TS} NOT NULL, updated_at {_TS} NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS mutation_items (
        item_id TEXT PRIMARY KEY, corpus_id TEXT NOT NULL, owner_id TEXT NOT NULL, kind TEXT NOT NULL,
        operator TEXT, parent_sha256 TEXT, sha256 TEXT NOT NULL, size INTEGER NOT NULL, data_b64 TEXT NOT NULL,
        position INTEGER NOT NULL, created_at {_TS} NOT NULL, UNIQUE (corpus_id, sha256))""",
    f"""CREATE TABLE IF NOT EXISTS mutation_runs (
        run_id TEXT PRIMARY KEY, corpus_id TEXT NOT NULL, owner_id TEXT NOT NULL, rng_seed INTEGER NOT NULL,
        params TEXT NOT NULL, stats TEXT NOT NULL, stored INTEGER NOT NULL, created_at {_TS} NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_mutation_corpora_owner ON mutation_corpora(owner_id)",
    "CREATE INDEX IF NOT EXISTS idx_mutation_items_corpus ON mutation_items(corpus_id, position)",
    "CREATE INDEX IF NOT EXISTS idx_mutation_items_owner ON mutation_items(owner_id)",
    "CREATE INDEX IF NOT EXISTS idx_mutation_runs_corpus ON mutation_runs(corpus_id, created_at)",
)


class CorpusError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def decode_input(data: str, encoding: str, max_bytes: int, label: str) -> bytes:
    if encoding == "base64":
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            raise CorpusError(422, f"{label} is not valid base64")
    elif encoding == "text":
        try:
            raw = data.encode("utf-8")
        except UnicodeEncodeError:
            raise CorpusError(422, f"{label} is not valid UTF-8 text")
    else:
        raise CorpusError(422, "encoding must be 'text' or 'base64'")
    if not raw:
        raise CorpusError(422, f"{label} is empty")
    if len(raw) > max_bytes:
        raise CorpusError(422, f"{label} is {len(raw)} bytes; the limit is {max_bytes}")
    return raw


def _as_text(raw: bytes) -> Optional[str]:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def limits() -> Dict[str, Any]:
    return {
        "operators": list(OPERATORS),
        "max_corpora": MAX_CORPORA_PER_USER,
        "max_items_per_corpus": MAX_ITEMS_PER_CORPUS,
        "max_bytes_per_user": MAX_BYTES_PER_USER,
        "max_seeds_per_request": MAX_SEEDS_PER_REQUEST,
        "max_seeds_per_run": MAX_SEEDS_PER_RUN,
        "max_dictionary_tokens": MAX_DICTIONARY_TOKENS,
        "max_token_bytes": MAX_TOKEN_BYTES,
        "max_item_bytes": bounds.HARD_MAX_ITEM_BYTES,
        "max_mutations_per_run": bounds.HARD_MAX_UNIQUE,
        "max_seconds_per_run": bounds.HARD_MAX_SECONDS,
    }


class MutationCorpusService:
    def __init__(self, db: Any):
        self.db = db
        self._ready = False
        self._locks: Dict[str, asyncio.Lock] = {}

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for statement in SCHEMA:
            await self.db.execute(statement)
        self._ready = True

    def _lock(self, owner: str) -> asyncio.Lock:
        # Serialises quota check + insert for one user within this process.
        return self._locks.setdefault(owner, asyncio.Lock())

    # ------------------------------------------------------------------ corpora
    async def _require(self, owner: str, corpus_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        row = await self.db.fetchone(
            "SELECT * FROM mutation_corpora WHERE corpus_id = ? AND owner_id = ?", (corpus_id, owner)
        )
        if not row:
            raise CorpusError(404, "Corpus not found")
        return dict(row)

    async def create_corpus(self, owner: str, name: str) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not name or len(name) > MAX_NAME_LENGTH or "\x00" in name:
            raise CorpusError(422, f"name must be 1-{MAX_NAME_LENGTH} characters")
        async with self._lock(owner):
            row = await self.db.fetchone("SELECT COUNT(*) AS c FROM mutation_corpora WHERE owner_id = ?", (owner,))
            if int(row["c"]) >= MAX_CORPORA_PER_USER:
                raise CorpusError(409, f"You already have {MAX_CORPORA_PER_USER} corpora; delete one first")
            corpus_id, now = str(uuid.uuid4()), time.time()
            await self.db.execute(
                "INSERT INTO mutation_corpora (corpus_id, owner_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (corpus_id, owner, name, now, now),
            )
        return await self.get_corpus(owner, corpus_id)

    async def _counts(self, corpus_id: str) -> Dict[str, int]:
        rows = await self.db.fetchall(
            "SELECT kind, COUNT(*) AS c, COALESCE(SUM(size), 0) AS b FROM mutation_items WHERE corpus_id = ? GROUP BY kind",
            (corpus_id,),
        )
        counts = {"seeds": 0, "mutations": 0, "bytes": 0}
        for row in rows:
            counts["seeds" if row["kind"] == "seed" else "mutations"] = int(row["c"])
            counts["bytes"] += int(row["b"])
        return counts

    async def list_corpora(self, owner: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall(
            "SELECT * FROM mutation_corpora WHERE owner_id = ? ORDER BY created_at DESC, corpus_id", (owner,)
        )
        return [{**dict(row), **await self._counts(row["corpus_id"])} for row in rows]

    async def get_corpus(self, owner: str, corpus_id: str) -> Dict[str, Any]:
        corpus = await self._require(owner, corpus_id)
        runs = await self.db.fetchall(
            "SELECT * FROM mutation_runs WHERE corpus_id = ? AND owner_id = ? ORDER BY created_at DESC LIMIT ?",
            (corpus_id, owner, RUNS_KEPT),
        )
        return {
            **corpus,
            **await self._counts(corpus_id),
            "runs": [
                {**dict(run), "params": json.loads(run["params"]), "stats": json.loads(run["stats"])} for run in runs
            ],
        }

    async def delete_corpus(self, owner: str, corpus_id: str) -> None:
        # Under the lock so a running generate cannot leave items behind for a deleted corpus.
        async with self._lock(owner):
            await self._require(owner, corpus_id)
            for table in ("mutation_items", "mutation_runs", "mutation_corpora"):
                await self.db.execute(f"DELETE FROM {table} WHERE corpus_id = ? AND owner_id = ?", (corpus_id, owner))

    # ------------------------------------------------------------------ items
    async def _usage(self, owner: str, corpus_id: str) -> Dict[str, int]:
        corpus = await self.db.fetchone(
            "SELECT COUNT(*) AS c, COALESCE(MAX(position), 0) AS p FROM mutation_items WHERE corpus_id = ?", (corpus_id,)
        )
        user = await self.db.fetchone(
            "SELECT COALESCE(SUM(size), 0) AS b FROM mutation_items WHERE owner_id = ?", (owner,)
        )
        return {"items": int(corpus["c"]), "position": int(corpus["p"]), "bytes": int(user["b"])}

    async def _insert(self, owner: str, corpus_id: str, rows: List[tuple], position: int) -> int:
        """rows: (kind, operator, parent_sha256, bytes). Returns the number actually inserted."""
        now, inserted = time.time(), 0
        for start in range(0, len(rows), _INSERT_BATCH):
            params: List[Any] = []
            batch = rows[start:start + _INSERT_BATCH]
            for offset, (kind, operator, parent, raw) in enumerate(batch, start + 1):
                params.extend((
                    str(uuid.uuid4()), corpus_id, owner, kind, operator, parent, MutationSession.digest(raw),
                    len(raw), base64.b64encode(raw).decode("ascii"), position + offset, now,
                ))
            values = ",".join(["(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"] * len(batch))
            result = await self.db.execute(
                "INSERT INTO mutation_items (item_id, corpus_id, owner_id, kind, operator, parent_sha256, sha256, "
                f"size, data_b64, position, created_at) VALUES {values} ON CONFLICT (corpus_id, sha256) DO NOTHING",
                tuple(params),
            )
            inserted += max(result.rowcount, 0)
        await self.db.execute("UPDATE mutation_corpora SET updated_at = ? WHERE corpus_id = ?", (now, corpus_id))
        return inserted

    async def add_seeds(self, owner: str, corpus_id: str, seeds: Sequence[Dict[str, str]]) -> Dict[str, int]:
        if not seeds or len(seeds) > MAX_SEEDS_PER_REQUEST:
            raise CorpusError(422, f"Send between 1 and {MAX_SEEDS_PER_REQUEST} seeds")
        decoded = [
            decode_input(s.get("data", ""), s.get("encoding", "text"), bounds.HARD_MAX_ITEM_BYTES, f"seed {i + 1}")
            for i, s in enumerate(seeds)
        ]
        unique = {MutationSession.digest(raw): raw for raw in decoded}
        async with self._lock(owner):
            await self._require(owner, corpus_id)
            new, promote, duplicates = [], [], len(decoded) - len(unique)
            for digest, raw in unique.items():
                existing = await self.db.fetchone(
                    "SELECT item_id, kind FROM mutation_items WHERE corpus_id = ? AND sha256 = ?", (corpus_id, digest)
                )
                if existing is None:
                    new.append(("seed", None, None, raw))
                elif existing["kind"] == "seed":
                    duplicates += 1
                else:
                    promote.append(existing["item_id"])
            usage = await self._usage(owner, corpus_id)
            if usage["items"] + len(new) > MAX_ITEMS_PER_CORPUS:
                raise CorpusError(409, f"A corpus holds at most {MAX_ITEMS_PER_CORPUS} items")
            if usage["bytes"] + sum(len(r[3]) for r in new) > MAX_BYTES_PER_USER:
                raise CorpusError(409, f"Your corpora may hold at most {MAX_BYTES_PER_USER} bytes in total")
            # Nothing is written until the whole request is known to fit.
            for item_id in promote:
                await self.db.execute("UPDATE mutation_items SET kind = 'seed' WHERE item_id = ?", (item_id,))
            added = await self._insert(owner, corpus_id, new, usage["position"]) if new else 0
        return {"added": added, "promoted": len(promote), "duplicates": duplicates}

    async def list_items(
        self, owner: str, corpus_id: str, kind: Optional[str] = None, limit: int = 50, offset: int = 0
    ) -> Dict[str, Any]:
        await self._require(owner, corpus_id)
        if kind not in (None, "seed", "mutation"):
            raise CorpusError(422, "kind must be 'seed' or 'mutation'")
        limit, offset = max(1, min(int(limit), 200)), max(0, int(offset))
        where, params = "corpus_id = ? AND owner_id = ?", [corpus_id, owner]
        if kind:
            where += " AND kind = ?"
            params.append(kind)
        total = await self.db.fetchone(f"SELECT COUNT(*) AS c FROM mutation_items WHERE {where}", tuple(params))
        rows = await self.db.fetchall(
            f"SELECT * FROM mutation_items WHERE {where} ORDER BY position, item_id LIMIT ? OFFSET ?",
            tuple(params + [limit, offset]),
        )
        items = []
        for row in rows:
            raw = base64.b64decode(row["data_b64"])
            items.append({
                "item_id": row["item_id"], "kind": row["kind"], "operator": row["operator"],
                "parent_sha256": row["parent_sha256"], "sha256": row["sha256"], "size": row["size"],
                "data_base64": row["data_b64"],
                "preview": raw[:PREVIEW_BYTES].decode("utf-8", errors="backslashreplace"),
                "preview_truncated": len(raw) > PREVIEW_BYTES,
                "is_text": _as_text(raw) is not None,
            })
        return {"items": items, "total": int(total["c"]), "limit": limit, "offset": offset}

    async def delete_item(self, owner: str, corpus_id: str, item_id: str) -> None:
        await self._require(owner, corpus_id)
        result = await self.db.execute(
            "DELETE FROM mutation_items WHERE item_id = ? AND corpus_id = ? AND owner_id = ?",
            (item_id, corpus_id, owner),
        )
        if result.rowcount == 0:
            raise CorpusError(404, "Item not found")

    async def clear_mutations(self, owner: str, corpus_id: str) -> int:
        await self._require(owner, corpus_id)
        result = await self.db.execute(
            "DELETE FROM mutation_items WHERE corpus_id = ? AND owner_id = ? AND kind = 'mutation'", (corpus_id, owner)
        )
        return max(result.rowcount, 0)

    # ------------------------------------------------------------------ generation
    async def generate(
        self,
        owner: str,
        corpus_id: str,
        count: int,
        operators: Optional[Sequence[str]] = None,
        dictionary: Optional[Sequence[Dict[str, str]]] = None,
        rng_seed: Optional[int] = None,
    ) -> Dict[str, Any]:
        if not 1 <= count <= bounds.HARD_MAX_UNIQUE:
            raise CorpusError(422, f"count must be between 1 and {bounds.HARD_MAX_UNIQUE}")
        if dictionary and len(dictionary) > MAX_DICTIONARY_TOKENS:
            raise CorpusError(422, f"At most {MAX_DICTIONARY_TOKENS} dictionary tokens")
        tokens = [
            decode_input(t.get("data", ""), t.get("encoding", "text"), MAX_TOKEN_BYTES, f"dictionary token {i + 1}")
            for i, t in enumerate(dictionary or [])
        ]
        if rng_seed is None:
            rng_seed = secrets.randbelow(MAX_RNG_SEED)
        if not 0 <= rng_seed <= MAX_RNG_SEED:
            raise CorpusError(422, f"rng_seed must be between 0 and {MAX_RNG_SEED}")

        async with self._lock(owner):
            await self._require(owner, corpus_id)
            seed_rows = await self.db.fetchall(
                "SELECT sha256, data_b64 FROM mutation_items WHERE corpus_id = ? AND owner_id = ? AND kind = 'seed' "
                "ORDER BY position, item_id LIMIT ?",
                (corpus_id, owner, MAX_SEEDS_PER_RUN),
            )
            if not seed_rows:
                raise CorpusError(409, "Add at least one seed before generating")
            usage = await self._usage(owner, corpus_id)
            room = MAX_ITEMS_PER_CORPUS - usage["items"]
            byte_room = MAX_BYTES_PER_USER - usage["bytes"]
            if room <= 0 or byte_room <= 0:
                raise CorpusError(409, "Storage limit reached; delete mutations or a corpus first")
            try:
                fuzzer = AdvancedFuzzer(
                    [base64.b64decode(r["data_b64"]) for r in seed_rows],
                    operators=operators, dictionary=tokens, rng_seed=rng_seed,
                )
            except ValueError as exc:
                raise CorpusError(422, str(exc))
            session = MutationSession(max_unique=min(count, room), max_total_bytes=byte_room)
            known = await self.db.fetchall(
                "SELECT sha256 FROM mutation_items WHERE corpus_id = ?", (corpus_id,)
            )
            for row in known:
                session.remember(row["sha256"])
            produced = await asyncio.to_thread(fuzzer.generate, session)
            rows = [
                ("mutation", operator, seed_rows[index]["sha256"], raw) for raw, operator, index in produced
            ]
            stored = await self._insert(owner, corpus_id, rows, usage["position"]) if rows else 0
            stats = session.stats()
            params = {
                "requested": count, "operators": fuzzer.operators, "seeds_used": len(seed_rows),
                "dictionary": [base64.b64encode(t).decode("ascii") for t in tokens],
                "corpus_items_before": usage["items"],
            }
            run_id = str(uuid.uuid4())
            await self.db.execute(
                "INSERT INTO mutation_runs (run_id, corpus_id, owner_id, rng_seed, params, stats, stored, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, corpus_id, owner, rng_seed, json.dumps(params), json.dumps(stats), stored, time.time()),
            )
            await self.db.execute(
                "DELETE FROM mutation_runs WHERE corpus_id = ? AND run_id NOT IN "
                "(SELECT run_id FROM mutation_runs WHERE corpus_id = ? ORDER BY created_at DESC LIMIT ?)",
                (corpus_id, corpus_id, RUNS_KEPT),
            )
        return {"run_id": run_id, "rng_seed": rng_seed, "requested": count, "stored": stored, "stats": stats}

    # ------------------------------------------------------------------ export
    async def export(self, owner: str, corpus_id: str, export_format: str):
        """Returns (content, media_type, filename)."""
        if export_format not in ("jsonl", "zip"):
            raise CorpusError(422, "format must be 'jsonl' or 'zip'")
        await self._require(owner, corpus_id)
        rows = await self.db.fetchall(
            "SELECT * FROM mutation_items WHERE corpus_id = ? AND owner_id = ? ORDER BY position, item_id LIMIT ?",
            (corpus_id, owner, MAX_ITEMS_PER_CORPUS),
        )
        if not rows:
            raise CorpusError(409, "The corpus is empty")
        content = await asyncio.to_thread(_pack, rows, export_format)
        media = "application/zip" if export_format == "zip" else "application/x-ndjson"
        return content, media, f"corpus-{corpus_id[:8]}.{export_format}"


def _pack(rows: List[Dict[str, Any]], export_format: str) -> bytes:
    def describe(row):
        return {key: row[key] for key in ("kind", "operator", "parent_sha256", "sha256", "size")}

    if export_format == "jsonl":
        lines = []
        for row in rows:
            record = describe(row)
            record["data_base64"] = row["data_b64"]
            text = _as_text(base64.b64decode(row["data_b64"]))
            if text is not None:
                record["text"] = text
            lines.append(json.dumps(record))
        return ("\n".join(lines) + "\n").encode("utf-8")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        # Entry names come only from our own digests, never from user input.
        for row in rows:
            folder = "seeds" if row["kind"] == "seed" else "mutations"
            archive.writestr(f"{folder}/{row['sha256']}", base64.b64decode(row["data_b64"]))
        archive.writestr("manifest.json", json.dumps([describe(row) for row in rows], indent=1))
    return buffer.getvalue()
