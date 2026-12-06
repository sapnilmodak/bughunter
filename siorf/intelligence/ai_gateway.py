"""AI gateway: the ONLY path from the Intelligence Core to a language model.

Rules enforced here (and tested): disabled per workspace by default; context is built from stored facts only and redacted before
it leaves the process; evidence CONTENT is never sent (only ids, types and hashes); every call is audited (prompt hash, context ids,
outcome, latency) without storing the prompt; output is returned labelled `ai_generated`, with citation checking, and is never
written back into findings, assets, relationships, risk or any verified record. If no provider is reachable the call fails with an
honest 503: there is no canned or simulated answer."""
from __future__ import annotations

import re
import time
import uuid
from typing import Any, Dict, List, Optional, Protocol

from siorf.intelligence import normalize as nz
from siorf.intelligence.errors import IntelligenceError

PURPOSES = ("explain_finding", "summarize_asset", "explain_attack_path", "explain_privilege_finding")
TASKS = {"explain_finding": "Explain this security finding to an analyst: what it means, why the stated severity applies, and what to verify next.",
         "summarize_asset": "Summarize the security posture of this asset using only the findings listed.",
         "explain_attack_path": "Explain this identity attack path step by step in plain language: what each step relies on, which steps are only conditional or inferred, and what the single most effective fix is. It is a configuration path, not a confirmed compromise.",
         "explain_privilege_finding": "Explain why this identity privilege finding matters and compare the remediation options. Do not claim the weakness was exploited."}
MAX_CONTEXT_CHARS = 6000
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


class Provider(Protocol):
    name: str
    model: Optional[str]

    async def available(self) -> Optional[str]:
        """None when ready, otherwise the human-readable reason it is not."""

    async def generate(self, prompt: str, max_tokens: int) -> str: ...


class OllamaProvider:
    """Local, air-gapped model through the platform's existing LocalLLMService configuration (no data leaves the deployment)."""
    name = "ollama-local"

    def __init__(self) -> None:
        from siorf.api.services.local_llm_service import LocalLLMService
        self._svc = LocalLLMService()
        self.model = self._svc.settings()["model"]

    async def available(self) -> Optional[str]:
        st = await self._svc.status()
        return None if (st["reachable"] and st["model_available"]) else str(st["message"])

    async def generate(self, prompt: str, max_tokens: int) -> str:
        import httpx
        s = self._svc.settings()
        async with httpx.AsyncClient(timeout=float(self._svc.config.get("timeout", 60.0))) as c:
            r = await c.post(f"{s['base_url']}/api/generate", json={"model": s["model"], "prompt": prompt, "stream": False,
                                                                  "options": {"temperature": s["temperature"], "num_ctx": s["context_tokens"], "num_predict": min(max_tokens, s["max_tokens"])}})
            r.raise_for_status()
            return str(r.json().get("response") or "")


class AIGateway:
    def __init__(self, service: Any, provider: Optional[Provider] = None, loaders: Optional[Dict[str, Any]] = None):
        self.svc = service
        self._provider = provider
        self._loaders = loaders or {}      # purpose -> async fn(ws, entity_id) -> {"facts": dict, "ids": [..]} (used by Phase 2 for paths/findings)

    def provider(self) -> Provider:
        if self._provider is None:
            self._provider = OllamaProvider()
        return self._provider

    async def status(self, ws: str) -> Dict[str, Any]:
        enabled = bool((await self.svc.get_settings(ws)).get("ai_enabled"))
        try:
            p = self.provider()
            reason = await p.available()
            return {"enabled": enabled, "provider": p.name, "model": p.model, "ready": enabled and reason is None, "reason": None if reason is None else reason}
        except Exception as exc:
            return {"enabled": enabled, "provider": None, "model": None, "ready": False, "reason": f"{type(exc).__name__}: {exc}"[:300]}

    # ------------------------------------------------------------------ context (facts only, redacted, bounded)
    async def _context(self, ws: str, purpose: str, kind: str, eid: str) -> Dict[str, Any]:
        if purpose in self._loaders:
            loaded = await self._loaders[purpose](ws, eid)                  # 404s for other tenants' ids happen inside the loader
            return {"facts": nz.redact(loaded["facts"]), "ids": loaded["ids"]}
        if purpose == "explain_finding":
            f = await self.svc.get_finding(ws, eid)
            ev = [{"evidence_id": e["evidence_id"], "type": e["evidence_type"], "sha256": e["content_hash"], "integrity": e["integrity_status"]} for e in f["evidence"][:10]]
            facts = {"finding_id": f["finding_id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"], "verification_status": f["verification_status"],
                     "lifecycle_status": f["lifecycle_status"], "source_engine": f["source_engine"], "category": f["category"], "description": (f["description"] or "")[:1500],
                     "references": [f"{r['ref_type']}:{r['ref_value']}" for r in f["refs"]], "asset": f["asset"], "evidence": ev}
            ids = [f["finding_id"]] + [e["evidence_id"] for e in ev]
        elif purpose == "summarize_asset":
            a = await self.svc.get_asset(ws, eid)
            fs = (await self.svc.asset_findings(ws, eid, limit=20))["items"]
            facts = {"asset_id": a["asset_id"], "type": a["asset_type"], "name": a["display_name"], "lifecycle": a["lifecycle_status"], "criticality": a["criticality"],
                     "first_seen": a["first_seen"], "last_seen": a["last_seen"], "identifiers": a["identifiers"][:20],
                     "findings": [{"finding_id": f["finding_id"], "title": f["title"], "severity": f["severity"], "status": f["lifecycle_status"], "verification": f["verification_status"]} for f in fs]}
            ids = [a["asset_id"]] + [f["finding_id"] for f in fs]
        else:
            raise IntelligenceError(f"purpose must be one of {list(PURPOSES)}", 422)
        return {"facts": nz.redact(facts), "ids": ids}

    @staticmethod
    def _prompt(purpose: str, facts: Dict[str, Any]) -> str:
        import json
        body = json.dumps(facts, sort_keys=True, default=str)[:MAX_CONTEXT_CHARS]
        task = TASKS[purpose]
        return ("You are a security analysis assistant. Use ONLY the JSON facts below. Do not invent vulnerabilities, hosts, versions, CVEs or evidence. "
                "If a fact is unknown say so. Cite the ids you rely on in square brackets. You cannot change any record.\n"
                f"TASK: {task}\nFACTS:\n{body}\nANSWER:")

    async def ask(self, ws: str, actor: str, purpose: str, entity_id: str) -> Dict[str, Any]:
        await self.svc.ensure_schema()
        if purpose not in PURPOSES:
            raise IntelligenceError(f"purpose must be one of {list(PURPOSES)}", 422)
        if not (await self.svc.get_settings(ws)).get("ai_enabled"):
            raise IntelligenceError("AI assistance is disabled for this workspace (Intelligence Settings → ai_enabled)", 403)
        kind = {"explain_finding": "finding", "summarize_asset": "asset", "explain_attack_path": "attack_path", "explain_privilege_finding": "privilege_finding"}[purpose]
        ctx = await self._context(ws, purpose, kind, entity_id)            # 404 for unknown / other-tenant ids happens here
        prompt = self._prompt(purpose, ctx["facts"])
        phash = nz.content_hash(prompt)
        t0 = time.perf_counter()
        outcome, error, answer = "ok", None, ""
        try:
            p = self.provider()
            reason = await p.available()
            if reason is not None:
                outcome, error = "unavailable", reason
            else:
                answer = (await p.generate(prompt, 700)).strip()
                if not answer:
                    outcome, error = "empty", "model returned no text"
        except Exception as exc:
            outcome, error = "error", f"{type(exc).__name__}: {exc}"[:300]
        latency = int((time.perf_counter() - t0) * 1000)
        pname = getattr(self._provider, "name", "unconfigured")
        await self.svc.db.execute("INSERT INTO ic_ai_audit VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), ws, actor, purpose, kind, entity_id, pname, getattr(self._provider, "model", None), phash, ",".join(ctx["ids"]), outcome, error, latency, None, None, time.time()))
        if outcome != "ok":
            raise IntelligenceError(f"AI assistance unavailable: {error}", 503)
        answer = nz.redact(answer)                                           # never echo a secret even if the model produced one
        cited = set(_UUID.findall(answer))
        unknown = sorted(c for c in cited if c not in set(ctx["ids"]))
        return {"kind": "ai_generated", "verified": False, "purpose": purpose, "entity_id": entity_id, "answer": answer, "provider": pname, "model": getattr(self._provider, "model", None),
                "context_ids": ctx["ids"], "unverified_citations": unknown,
                "disclaimer": "Generated text. It is not a verified fact, was not written to any record, and must be checked against the cited evidence."}

    async def audit_log(self, ws: str, limit: int = 50) -> List[Dict[str, Any]]:
        await self.svc.ensure_schema()
        return await self.svc.db.fetchall("SELECT audit_id, actor, purpose, entity_kind, entity_id, provider, model, prompt_hash, outcome, error, latency_ms, created_at FROM ic_ai_audit WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?", (ws, max(1, min(limit, 200))))
