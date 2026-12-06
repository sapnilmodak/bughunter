"""AI-planned multi-step business-logic attack chains.

Per-scan, this asks an LLM to look at the endpoints/forms discovered during
the scan's discovery phase and propose an ORDER + COMPOSITION of calls to
BusinessLogicEngine's existing, already-scope-gated test methods
(test_price_manipulation, test_negative_quantity, test_coupon_stacking,
test_workflow_skip) - e.g. "this looks like a checkout flow: test workflow
step-skipping on it, and if the cart form has a price-like field, also try
price manipulation on it."

This is deliberately NOT a general "AI writes and runs arbitrary HTTP
requests" executor. attack_engine/chain_builder.py already provides that
shape (ChainBuilder.execute_chain fires raw HTTP steps) but has zero scope/
authorization gates of its own - see its module docstring history. Reusing
it here would mean AI-planned steps bypass every gate every other engine in
this codebase goes through. Instead, the LLM's output is validated against
a strict allowlist of (method_name, required_args) before anything runs,
and every actual request happens through BusinessLogicEngine, which calls
AttackEngineBase.validate_scope() before firing - identical to
SQLIEngine/XSSEngine's own gate. The LLM never gets to construct or send a
raw request; it only gets to pick which already-safe primitive runs, on
which discovered target, with which field mapping.

Auto-fires (no separate manual-approval step) once ml.ai_fuzzing is
enabled, consistent with how AIPayloadGenerator's payloads already fire
automatically alongside deterministic ones - see that module's docstring.
Draws from the same per-scan AIFuzzingBudget as payload generation.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from siorf.attack_engine.ai_payload_generator import AIFuzzingBudget
from siorf.attack_engine.business_logic_engine import BusinessLogicEngine
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Strict allowlist: the only methods an AI-planned step may invoke, and the
# argument keys it's allowed to supply. Anything else in the model's output
# is dropped rather than executed - this is what keeps "AI plans steps" from
# becoming "AI executes arbitrary code/requests".
_ALLOWED_STEPS: Dict[str, Dict[str, Any]] = {
    "test_price_manipulation": {"required": {"checkout_endpoint", "request_template", "field_map"}, "optional": {"auth_header"}},
    "test_negative_quantity": {"required": {"checkout_endpoint", "request_template", "field_map"}, "optional": {"auth_header"}},
    "test_coupon_stacking": {"required": {"checkout_endpoint", "request_template", "field_map", "coupon_codes"}, "optional": {"auth_header"}},
    "test_workflow_skip": {"required": {"workflow_steps"}, "optional": {"auth_header"}},
}

_SYSTEM_PROMPT = (
    "You are a business-logic security testing planner. You are given a "
    "list of forms/endpoints discovered on a target the operator has "
    "already authorized for security testing. Your job is to decide which "
    "of these ALREADY-IMPLEMENTED test primitives (and in what order) "
    "should be run - you are choosing WHICH primitive applies to WHICH "
    "discovered endpoint, not writing new test logic or raw HTTP requests. "
    "Available primitives:\n"
    "- test_price_manipulation(checkout_endpoint, request_template, field_map): "
    "field_map must include 'price' mapped to the request_template key that "
    "holds a price/amount value.\n"
    "- test_negative_quantity(checkout_endpoint, request_template, field_map): "
    "field_map must include 'quantity'.\n"
    "- test_coupon_stacking(checkout_endpoint, request_template, field_map, coupon_codes): "
    "field_map must include 'coupon'; coupon_codes needs at least 2 codes "
    "ONLY if you saw evidence of valid codes in the provided data - "
    "otherwise skip this primitive entirely rather than inventing codes.\n"
    "- test_workflow_skip(workflow_steps): an ordered list of step URLs "
    "(e.g. [cart_url, shipping_url, payment_url, confirm_url]) inferred "
    "from the discovered endpoints - only propose this when you can see at "
    "least 2 plausible ordered steps in the data.\n"
    "request_template must be built ONLY from field names you actually saw "
    "in the provided form data - do not invent field names. Only propose a "
    "step when the discovered data plausibly supports it; it is correct "
    "and expected to return zero steps when nothing looks like a checkout/"
    "workflow. Reply with ONLY a single JSON object, no prose, no markdown "
    'fences, of the exact shape {"steps": [{"method": "<one of the names '
    'above>", "args": {...}}, ...]}.'
)


class AIBusinessLogicChainPlanner:
    """Plans and executes an AI-selected sequence of BusinessLogicEngine calls."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        from siorf.attack_engine.ai_payload_generator import AIPayloadGenerator
        # Reuse AIPayloadGenerator purely as the LLM transport (backend
        # selection, budget, ollama/openrouter call plumbing) rather than
        # duplicating that logic - this class only adds the chain-planning
        # prompt/validation/execution layer on top.
        self._llm = AIPayloadGenerator(config=self.config)
        self.engine = BusinessLogicEngine(config=self.config)
        self.max_steps = int((self.config.get("ai_fuzzing") or {}).get("max_chain_steps", 4))

    async def close(self) -> None:
        await self.engine.close()

    async def plan_and_execute(
        self,
        target: str,
        discovered_forms: List[Dict[str, Any]],
        discovered_endpoints: List[str],
    ) -> List[Dict[str, Any]]:
        """Returns a list of finding dicts produced by whichever steps the
        model proposed and validation allowed to run. Empty list on any
        failure/disabled/no-plausible-target state - never raises."""
        if not self._llm.enabled:
            return []
        if not discovered_forms and not discovered_endpoints:
            return []

        plan = await self._get_plan(target, discovered_forms, discovered_endpoints)
        if not plan:
            return []

        findings: List[Dict[str, Any]] = []
        executed_steps: List[Dict[str, Any]] = []
        for step in plan[: self.max_steps]:
            method_name = step.get("method")
            args = step.get("args") if isinstance(step.get("args"), dict) else {}
            spec = _ALLOWED_STEPS.get(method_name)
            if not spec:
                logger.debug("AI chain step rejected: unknown method %r", method_name)
                continue
            missing = spec["required"] - set(args.keys())
            if missing:
                logger.debug("AI chain step rejected: %s missing args %s", method_name, missing)
                continue
            allowed_keys = spec["required"] | spec["optional"]
            call_args = {k: v for k, v in args.items() if k in allowed_keys}

            method = getattr(self.engine, method_name)
            try:
                # Every _ALLOWED_STEPS method validates scope internally
                # (AttackEngineBase.validate_scope) before sending anything -
                # identical gate to SQLIEngine.test()/XSSEngine.test(). This
                # call cannot bypass that; it can only choose to invoke it.
                step_findings = await method(**call_args)
            except Exception as exc:  # noqa: BLE001
                logger.warning("AI-planned business-logic step %s failed: %s", method_name, exc)
                step_findings = []

            executed_steps.append({"method": method_name, "args_summary": {k: str(v)[:200] for k, v in call_args.items()}})
            for f in step_findings or []:
                if isinstance(f, dict):
                    evidence = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
                    f["evidence"] = {
                        **evidence,
                        "ai_generated": True,
                        "ai_backend": self._llm.backend,
                        "ai_chain_step": method_name,
                    }
                    findings.append(f)

        if executed_steps:
            logger.info(
                "AI business-logic chain: executed %d step(s), %d finding(s) for %s",
                len(executed_steps), len(findings), target,
            )
        return findings

    async def _get_plan(
        self,
        target: str,
        discovered_forms: List[Dict[str, Any]],
        discovered_endpoints: List[str],
    ) -> List[Dict[str, Any]]:
        if self._llm.budget is not None and not self._llm.budget.try_consume():
            return []

        prompt = json.dumps({
            "target": target,
            "discovered_forms": discovered_forms[:15],
            "discovered_endpoints": discovered_endpoints[:30],
            "available_primitives": list(_ALLOWED_STEPS.keys()),
        }, ensure_ascii=False, default=str)[:12000]

        try:
            if self._llm.backend == "openrouter":
                raw = await self._call_openrouter(prompt)
            else:
                raw = await self._call_ollama(prompt)
        except Exception as exc:  # noqa: BLE001
            logger.warning("AI business-logic chain planning failed (%s backend): %s", self._llm.backend, exc)
            return []

        return self._parse_plan(raw)

    async def _call_ollama(self, prompt: str) -> str:
        import httpx
        async with httpx.AsyncClient(timeout=self._llm.timeout) as client:
            response = await client.post(
                f"{self._llm.ollama_base_url}/api/generate",
                json={
                    "model": self._llm.ollama_model,
                    "system": _SYSTEM_PROMPT,
                    "prompt": prompt,
                    "stream": False,
                    "format": "json",
                    "options": {"temperature": 0.2, "num_predict": 700},
                },
            )
            response.raise_for_status()
            data = response.json()
        return str(data.get("response", ""))

    async def _call_openrouter(self, prompt: str) -> str:
        if not self._llm.openrouter_api_key:
            return ""
        import httpx
        import os
        async with httpx.AsyncClient(timeout=self._llm.timeout) as client:
            response = await client.post(
                f"{self._llm.openrouter_base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self._llm.openrouter_api_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": os.getenv("OPENROUTER_SITE_URL", "http://localhost:3000"),
                    "X-Title": os.getenv("OPENROUTER_APP_TITLE", "Anaveshak"),
                },
                json={
                    "model": self._llm.openrouter_model,
                    "temperature": 0.2,
                    "max_tokens": 700,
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

    def _parse_plan(self, raw_text: str) -> List[Dict[str, Any]]:
        if not raw_text:
            return []
        match = re.search(r"\{.*\}", raw_text.strip(), re.DOTALL)
        if not match:
            return []
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return []
        steps = parsed.get("steps") if isinstance(parsed, dict) else None
        if not isinstance(steps, list):
            return []
        return [s for s in steps if isinstance(s, dict) and isinstance(s.get("method"), str)]
