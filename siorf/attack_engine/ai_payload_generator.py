"""AI-assisted payload generation.

Unlike PayloadGenerator (rule-based/algorithmic) and LimitlessMutator
(heuristic scoring), this module calls a real generative model to produce
additional, target-specific payload variants - seeded with the same
vulnerability type/context the deterministic generator already used, plus
any matched ExploitDB candidate for that finding's CVE/product when
available.

Supports two interchangeable backends, mirroring the two LLM services
already used elsewhere in this codebase for reasoning/review:
- "ollama": local model via siorf.api.services.local_llm_service pattern
  (air-gapped, no data leaves the host).
- "openrouter": cloud model via siorf.api.services.ai_review_service
  pattern (requires OPENROUTER_API_KEY).

This is additive: on any failure (model unreachable, bad response, disabled
config) it returns an empty list and callers fall back to the deterministic
payloads they already generated. It never blocks or replaces
PayloadGenerator/LimitlessMutator output - only supplements it, subject to
the same scope validation (AttackEngineBase.validate_scope) and http
timeouts each engine already enforces on every payload it fires.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

import httpx

from siorf.config import get_config
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

class AIFuzzingBudget:
    """Shared, scan-scoped cap on total AI payload-generation calls.

    One instance is constructed per scan job (see
    controller/orchestrator.py::_run_attacks) and threaded into every
    engine's shared attack_config dict, so all engines draw down the same
    counter instead of each engine/AIPayloadGenerator instance having its
    own unlimited call count. Deliberately not thread-safe with a lock -
    the attack phase's engines run on a single asyncio event loop, and a
    lock would only protect against real OS-thread races, not concurrent
    coroutines already interleaved cooperatively at await points; the
    check-then-increment below has no await in between so it can't
    interleave regardless.
    """

    def __init__(self, max_calls: int = 200):
        self.max_calls = max(0, int(max_calls))
        self.used = 0

    def try_consume(self) -> bool:
        if self.used >= self.max_calls:
            return False
        self.used += 1
        return True

    def remaining(self) -> int:
        return max(0, self.max_calls - self.used)


_SYSTEM_PROMPT = (
    "You are an offensive security payload-generation assistant helping test "
    "targets the operator has already confirmed are authorized for security "
    "testing. Given a vulnerability class, an injection context, and "
    "optional exploit intelligence (matched ExploitDB entries, prior probe "
    "responses), generate new candidate payload strings that a deterministic "
    "generator might not think of - unusual encodings, chained techniques, "
    "target-specific variations implied by the exploit intelligence. Do not "
    "explain, do not add commentary. Reply with ONLY a single JSON object of "
    'the exact shape {"payloads": ["<string>", "<string>", ...]} with at '
    "most the requested count of items, each a raw payload string ready to "
    "be sent as-is (no markdown fences, no numbering)."
)


class AIPayloadGenerator:
    """Generates additional payload variants via a configurable LLM backend."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        ai_cfg = get_config().get("ml.ai_fuzzing", {})
        merged = {**ai_cfg, **(self.config.get("ai_fuzzing") or {})}
        self.enabled = bool(merged.get("enabled", False))
        self.backend = str(merged.get("backend", "ollama")).lower()
        self.max_payloads = int(merged.get("max_payloads", 6))
        self.timeout = float(merged.get("timeout", 30.0))

        self.ollama_base_url = str(merged.get("ollama_base_url", "http://localhost:11434")).rstrip("/")
        self.ollama_model = str(merged.get("ollama_model", "qwen2.5-coder:7b"))

        self.openrouter_api_key = str(merged.get("openrouter_api_key") or os.getenv("OPENROUTER_API_KEY") or "")
        self.openrouter_model = str(merged.get("openrouter_model") or os.getenv("OPENROUTER_MODEL") or "qwen/qwen-2.5-coder-32b-instruct")
        self.openrouter_base_url = str(merged.get("openrouter_base_url") or os.getenv("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1").rstrip("/")

        # Scan-scoped shared budget (see AIFuzzingBudget docstring). Absent
        # when a caller constructs AIPayloadGenerator outside the
        # orchestrator's attack phase (e.g. ad-hoc/tests) - falls back to
        # unlimited in that case rather than failing, since there's no scan
        # to scope a budget to.
        self.budget: Optional[AIFuzzingBudget] = self.config.get("ai_budget")

        # Feedback loop state: per-instance history of which AI-generated
        # payloads actually triggered a finding, keyed by vuln_type. Mirrors
        # LimitlessMutator's in-memory, per-instance, no-persistence-layer
        # approach (see limitless_mutator.py's mutation_scores/
        # effectiveness_scores) rather than inventing a new storage
        # mechanism. Scoped to this AIPayloadGenerator instance's lifetime -
        # i.e. one scan, since each engine constructs its own instance per
        # SQLIEngine/XSSEngine/ExploitDBGuidedTester object (see
        # orchestrator.py's per-scan attack_config engine construction).
        self._successful_payloads: Dict[str, List[str]] = {}

    def report_outcome(self, vuln_type: str, payload: str, found_vulnerability: bool) -> None:
        """Record whether an AI-generated payload actually triggered a
        finding, so the next generate() call for the same vuln_type can
        show the model what already worked and steer it toward similar
        variants instead of repeating the same blind exploration. Purely
        additive bookkeeping - never raises, never blocks the caller."""
        if not found_vulnerability or not self.enabled:
            return
        bucket = self._successful_payloads.setdefault(vuln_type, [])
        if payload not in bucket:
            bucket.append(payload)
            del bucket[:-10]  # keep the list bounded; most recent successes matter most

    async def generate(
        self,
        vuln_type: str,
        context: str = "auto",
        count: Optional[int] = None,
        exploit_intel: Optional[Dict[str, Any]] = None,
        sample_response: Optional[str] = None,
    ) -> List[str]:
        """Generate additional AI payload variants, or [] on any failure/disabled.

        Same return shape as PayloadGenerator.generate() (List[str]) so
        callers can simply extend() their existing payload list.
        """
        if not self.enabled:
            return []

        if self.budget is not None and not self.budget.try_consume():
            logger.debug(
                "AI payload generation skipped: scan budget exhausted (%d/%d used)",
                self.budget.used, self.budget.max_calls,
            )
            return []

        n = int(count or self.max_payloads)
        n = max(1, min(n, self.max_payloads))
        prompt = self._build_prompt(vuln_type, context, n, exploit_intel, sample_response)

        try:
            if self.backend == "openrouter":
                raw = await self._call_openrouter(prompt)
            else:
                raw = await self._call_ollama(prompt)
        except Exception as exc:  # noqa: BLE001
            logger.warning("AI payload generation failed (%s backend): %s", self.backend, exc)
            return []

        payloads = self._parse_payloads(raw, n)
        if payloads:
            logger.info(
                "AI payload generator (%s) produced %d payload(s) for %s/%s",
                self.backend, len(payloads), vuln_type, context,
            )
        return payloads

    def _build_prompt(
        self,
        vuln_type: str,
        context: str,
        count: int,
        exploit_intel: Optional[Dict[str, Any]],
        sample_response: Optional[str],
    ) -> str:
        parts = [
            f"Vulnerability class: {vuln_type}",
            f"Injection context: {context}",
            f"Requested payload count: {count}",
        ]
        if exploit_intel:
            compact = {
                "edb_id": exploit_intel.get("edb_id"),
                "title": exploit_intel.get("title") or exploit_intel.get("description"),
                "cve_ids": exploit_intel.get("cve_ids"),
                "extracted_payload_hints": exploit_intel.get("payload_hints"),
            }
            compact = {k: v for k, v in compact.items() if v}
            if compact:
                parts.append(f"Matched exploit intelligence:\n{json.dumps(compact, ensure_ascii=False)[:2000]}")
        if sample_response:
            parts.append(f"Baseline response sample (truncated):\n{str(sample_response)[:1500]}")

        prior_successes = self._successful_payloads.get(vuln_type)
        if prior_successes:
            parts.append(
                "Payloads that ALREADY confirmed a real finding earlier in this same scan "
                "(for a different endpoint/parameter of the same vulnerability class) - "
                "generate NEW variants inspired by what made these work (technique, "
                "encoding, structure), not verbatim repeats:\n"
                + json.dumps(prior_successes[-5:], ensure_ascii=False)
            )
        return "\n\n".join(parts)

    async def _call_ollama(self, prompt: str) -> str:
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                f"{self.ollama_base_url}/api/generate",
                json={
                    "model": self.ollama_model,
                    "system": _SYSTEM_PROMPT,
                    "prompt": prompt,
                    "stream": False,
                    "format": "json",
                    "options": {"temperature": 0.4, "num_predict": 500},
                },
            )
            response.raise_for_status()
            data = response.json()
        return str(data.get("response", ""))

    async def _call_openrouter(self, prompt: str) -> str:
        if not self.openrouter_api_key:
            return ""
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                f"{self.openrouter_base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.openrouter_api_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": os.getenv("OPENROUTER_SITE_URL", "http://localhost:3000"),
                    "X-Title": os.getenv("OPENROUTER_APP_TITLE", "Anaveshak"),
                },
                json={
                    "model": self.openrouter_model,
                    "temperature": 0.4,
                    "max_tokens": 500,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                },
            )
            response.raise_for_status()
            data = response.json()
        return str(((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "")

    def _parse_payloads(self, raw_text: str, limit: int) -> List[str]:
        if not raw_text:
            return []
        match = re.search(r"\{.*\}", raw_text.strip(), re.DOTALL)
        if not match:
            return []
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return []
        items = parsed.get("payloads") if isinstance(parsed, dict) else None
        if not isinstance(items, list):
            return []
        out: List[str] = []
        for item in items:
            s = str(item)
            if s and s not in out:
                out.append(s)
            if len(out) >= limit:
                break
        return out
