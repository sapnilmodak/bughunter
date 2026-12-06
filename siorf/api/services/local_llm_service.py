"""Local air-gapped LLM integration.

The LLM is a reasoning/explanation layer over local RAG context. It never
executes PoCs and never replaces deterministic scope/confirmation gates.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

import httpx

from siorf.api.services.llm_guardrails import (
    collect_evidence_ids,
    enforce_cited_summary,
    require_evidence_ids,
)
from siorf.config import get_config
from siorf.utils.logger import Logger


class LocalLLMService:
    def __init__(self):
        self.config = get_config().get("ml.local_llm", {})
        self.logger = Logger.get_logger(__name__)

    def settings(self) -> Dict[str, Any]:
        return {
            "enabled": bool(self.config.get("enabled", True)),
            "provider": self.config.get("provider", "ollama"),
            "base_url": self.config.get("base_url", "http://localhost:11434"),
            "model": self.config.get("model", "qwen2.5-coder:7b"),
            "cpu_only": bool(self.config.get("cpu_only", True)),
            "quantization": self.config.get("quantization", "q4_K_M"),
            "context_tokens": int(self.config.get("context_tokens", 4096)),
            "max_tokens": int(self.config.get("max_tokens", 900)),
            "temperature": float(self.config.get("temperature", 0.1)),
        }

    async def status(self) -> Dict[str, Any]:
        settings = self.settings()
        if not settings["enabled"]:
            return {**settings, "reachable": False, "model_available": False, "models": [], "message": "Local LLM is disabled"}

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(f"{settings['base_url']}/api/tags")
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            return {
                **settings,
                "reachable": False,
                "model_available": False,
                "models": [],
                "message": f"Ollama is not reachable: {exc}",
            }

        models = [item.get("name") for item in data.get("models", []) if item.get("name")]
        model_available = settings["model"] in models or any(name.startswith(settings["model"] + ":") for name in models)
        return {
            **settings,
            "reachable": True,
            "model_available": model_available,
            "models": models,
            "message": "Ready" if model_available else f"Model {settings['model']} is not pulled yet",
        }

    async def generate(
        self,
        prompt: str,
        *,
        system: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Generic single-shot generation over the local model. Used by the Sakha
        assistant; callers do their own prompt building and guardrails."""
        settings = self.settings()
        if not settings["enabled"]:
            return {"available": False, "text": "", "message": "Local LLM is disabled", "model": settings["model"]}
        payload: Dict[str, Any] = {
            "model": settings["model"],
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": settings["temperature"] if temperature is None else float(temperature),
                "num_ctx": settings["context_tokens"],
                "num_predict": settings["max_tokens"] if max_tokens is None else int(max_tokens),
            },
        }
        if system:
            payload["system"] = system
        try:
            async with httpx.AsyncClient(timeout=float(self.config.get("timeout", 60.0))) as client:
                response = await client.post(f"{settings['base_url']}/api/generate", json=payload)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Local LLM generate failed: {exc}")
            return {"available": False, "text": "", "message": f"Local LLM generation failed: {exc}", "model": settings["model"]}
        return {"available": True, "text": (data.get("response") or "").strip(), "message": "ok", "model": settings["model"]}

    async def generate_stream(
        self,
        prompt: str,
        *,
        system: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ):
        """Yield text chunks from the local model as they are produced (ollama stream).
        Yields nothing if the model is disabled or unreachable (caller treats empty as offline)."""
        settings = self.settings()
        if not settings["enabled"]:
            return
        payload: Dict[str, Any] = {
            "model": settings["model"],
            "prompt": prompt,
            "stream": True,
            "options": {
                "temperature": settings["temperature"] if temperature is None else float(temperature),
                "num_ctx": settings["context_tokens"],
                "num_predict": settings["max_tokens"] if max_tokens is None else int(max_tokens),
            },
        }
        if system:
            payload["system"] = system
        try:
            async with httpx.AsyncClient(timeout=float(self.config.get("timeout", 120.0))) as client:
                async with client.stream("POST", f"{settings['base_url']}/api/generate", json=payload) as response:
                    response.raise_for_status()
                    async for line in response.aiter_lines():
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except ValueError:
                            continue
                        chunk = obj.get("response")
                        if chunk:
                            yield chunk
                        if obj.get("done"):
                            break
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Local LLM stream failed: {exc}")
            return

    async def reason_about_exploit_intel(
        self,
        query: Optional[str],
        target_context: Optional[Dict[str, Any]],
        analysis: Dict[str, Any],
    ) -> Dict[str, Any]:
        evidence_ids = collect_evidence_ids(analysis, target_context or {})
        refusal = require_evidence_ids(analysis, target_context or {})
        if refusal is not None:
            return {
                **refusal,
                "status": await self.status(),
                "reasoning": "",
            }

        status = await self.status()
        if not status["reachable"] or not status["model_available"]:
            return {
                "available": False,
                "status": status,
                "reasoning": "",
                "message": status["message"],
            }

        prompt = self._build_prompt(query=query, target_context=target_context, analysis=analysis)
        settings = self.settings()
        try:
            async with httpx.AsyncClient(timeout=float(self.config.get("timeout", 60.0))) as client:
                response = await client.post(
                    f"{settings['base_url']}/api/generate",
                    json={
                        "model": settings["model"],
                        "prompt": prompt,
                        "stream": False,
                        "options": {
                            "temperature": settings["temperature"],
                            "num_ctx": settings["context_tokens"],
                            "num_predict": settings["max_tokens"],
                        },
                    },
                )
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Local LLM reasoning failed: {exc}")
            return {
                "available": False,
                "status": status,
                "reasoning": "",
                "message": f"Local LLM generation failed: {exc}",
            }

        reasoning = data.get("response", "").strip()
        guarded = enforce_cited_summary(
            summary=reasoning,
            allowed_ids=evidence_ids,
            fallback={"status": status, "evidence_ids": sorted(evidence_ids)},
            extra={"reasoning": reasoning},
        )
        if guarded.get("refused"):
            return {
                **guarded,
                "status": status,
                "reasoning": "",
                "evidence_ids": sorted(evidence_ids),
            }
        return {
            "available": True,
            "status": status,
            "reasoning": reasoning,
            "message": "Local LLM reasoning generated",
            "evidence_ids": sorted(evidence_ids),
        }

    def _build_prompt(
        self,
        query: Optional[str],
        target_context: Optional[Dict[str, Any]],
        analysis: Dict[str, Any],
    ) -> str:
        compact = {
            "query": query,
            "target_context": target_context or {},
            "exploit_candidates": self._take(analysis.get("exploit_candidates", []), 6),
            "generated_scan_tests": self._take(analysis.get("generated_scan_tests", []), 12),
            "payload_recommendations": self._take(analysis.get("payload_recommendations", []), 8),
            "recommended_test_plan": self._take(analysis.get("recommended_test_plan", []), 8),
            "execution_guidance": analysis.get("execution_guidance", {}),
            "findings": self._take(analysis.get("findings", []), 20),
            "evidence_ids": sorted(collect_evidence_ids(analysis, target_context or {})),
        }
        return (
            "You are Anaveshak's offline security reasoning assistant.\n"
            "Use only the local RAG/context below. Do not claim certainty beyond the evidence.\n"
            "Every claim MUST cite an evidence_id or finding_id from evidence_ids. "
            "Refuse to summarize if you cannot cite IDs.\n"
            "Never recommend blind destructive exploitation or automatic exploit execution.\n"
            "Return concise sections: Relevant CVE/PoC, Version Evidence, Safe Tests, Payload Classes, Risk/Danger, Manual Gate.\n\n"
            f"LOCAL_CONTEXT_JSON:\n{json.dumps(compact, ensure_ascii=False, indent=2)}\n"
        )

    def _take(self, value: Any, limit: int) -> List[Any]:
        if isinstance(value, list):
            return value[:limit]
        return []

    async def judge_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ask the local model to confirm or reject a single scan finding,
        as a second opinion on top of the deterministic multi-metric
        validator. Used only for findings that land in the ambiguous
        confidence band - a clean accept/reject never needs this.

        Returns a dict with at least {"available": bool}; when available,
        also {"verdict": "confirmed"|"false_positive"|"uncertain",
        "confidence": float, "reason": str}.
        """
        refusal = require_evidence_ids(finding)
        if refusal is not None:
            # Allow endpoint+payload as a minimal evidence substitute for DAST
            if not (finding.get("endpoint") and (finding.get("payload") or finding.get("evidence"))):
                return {**refusal, "status": await self.status()}
            finding = {
                **finding,
                "evidence_id": finding.get("evidence_id")
                or finding.get("finding_id")
                or f"DAST:{finding.get('vulnerability') or finding.get('type')}:{finding.get('endpoint')}",
            }

        status = await self.status()
        if not status["reachable"] or not status["model_available"]:
            return {"available": False, "status": status, "message": status["message"]}

        prompt = self._build_judge_prompt(finding)
        if prompt is None:
            return {"available": False, "status": status, "message": "Insufficient evidence to judge"}

        settings = self.settings()
        try:
            async with httpx.AsyncClient(timeout=float(self.config.get("timeout", 60.0))) as client:
                response = await client.post(
                    f"{settings['base_url']}/api/generate",
                    json={
                        "model": settings["model"],
                        "system": self._JUDGE_SYSTEM_PROMPT,
                        "prompt": prompt,
                        "stream": False,
                        "format": "json",
                        "options": {
                            "temperature": settings["temperature"],
                            "num_ctx": settings["context_tokens"],
                            "num_predict": min(settings["max_tokens"], 200),
                        },
                    },
                )
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Local LLM finding judge failed: {exc}")
            return {"available": False, "status": status, "message": f"Local LLM generation failed: {exc}"}

        parsed = self._parse_verdict(data.get("response", ""))
        if parsed is None:
            return {"available": False, "status": status, "message": "Could not parse model output"}

        return {"available": True, "status": status, **parsed}

    _JUDGE_SYSTEM_PROMPT = (
        "You are a strict application security triage assistant. You are given "
        "one candidate vulnerability finding from an automated scanner, along "
        "with the request that was sent and the response that came back. "
        "Decide whether this is a genuine, exploitable vulnerability or a false "
        "positive. Be conservative: automated scanners over-report, so only "
        "confirm when the evidence in the response actually supports the "
        "claimed vulnerability type. Reply with ONLY a single JSON object, no "
        "prose, no markdown fences, matching exactly this shape:\n"
        '{"verdict": "confirmed" | "false_positive" | "uncertain", '
        '"confidence": <float 0.0-1.0>, "reason": "<one sentence>"}'
    )

    def _build_judge_prompt(self, finding: Dict[str, Any]) -> Optional[str]:
        vuln_type = finding.get("vulnerability") or finding.get("type") or "unknown"
        endpoint = finding.get("endpoint") or "unknown"
        method = finding.get("method") or "GET"
        parameter = finding.get("parameter")
        payload = finding.get("payload") or ""

        test_results = finding.get("test_results") or {}
        evidence = finding.get("evidence") or {}

        response_body = (
            test_results.get("body")
            or evidence.get("response_body")
            or evidence.get("body")
            or ""
        )
        if isinstance(response_body, bytes):
            response_body = response_body.decode("utf-8", errors="ignore")
        response_body = str(response_body)[:4000]

        status_code = test_results.get("status_code") or evidence.get("status_code")

        if not response_body and not evidence:
            return None

        lines = [
            f"Vulnerability type claimed: {vuln_type}",
            f"Endpoint: {method} {endpoint}",
        ]
        if parameter:
            lines.append(f"Parameter tested: {parameter}")
        if payload:
            lines.append(f"Payload sent: {str(payload)[:500]}")
        if status_code is not None:
            lines.append(f"Response status code: {status_code}")
        if evidence:
            safe_evidence = {k: v for k, v in evidence.items() if k != "response_body"}
            if safe_evidence:
                lines.append(f"Additional evidence: {json.dumps(safe_evidence, default=str)[:1000]}")
        if response_body:
            lines.append(f"Response body (truncated):\n{response_body}")

        return "\n".join(lines)

    def _parse_verdict(self, raw_text: str) -> Optional[Dict[str, Any]]:
        if not raw_text:
            return None
        text = raw_text.strip()
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return None

        verdict = str(parsed.get("verdict", "uncertain")).lower().strip()
        if verdict not in {"confirmed", "false_positive", "uncertain"}:
            verdict = "uncertain"
        try:
            confidence = float(parsed.get("confidence", 0.5))
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = min(1.0, max(0.0, confidence))
        reason = str(parsed.get("reason", ""))[:500]

        return {"verdict": verdict, "confidence": confidence, "reason": reason}

    async def explain_sast_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ask the local model for a short "why this is risky" explanation and
        a rough exploitability estimate for a single SAST finding.
        Enrichment only - never proposes new findings beyond what the
        deterministic SAST rules already flagged. Mirrors judge_finding()'s
        call shape/degrade-gracefully behavior.

        Returns a dict with at least {"available": bool}; when available,
        also {"explanation": str, "exploitability": "low"|"medium"|"high",
        "reason": str}.
        """
        refusal = require_evidence_ids(finding)
        if refusal is not None and not (
            finding.get("rule_id") and (finding.get("file") or finding.get("path"))
        ):
            # Accept rule_id+file as an evidence ref substitute for SAST
            return {**refusal, "status": await self.status()}
        # Synthesize a stable evidence token when only rule/file present
        if not collect_evidence_ids(finding) and finding.get("rule_id"):
            finding = {
                **finding,
                "evidence_id": f"SAST:{finding.get('rule_id')}:{finding.get('file') or finding.get('path')}:{finding.get('line')}",
            }

        status = await self.status()
        if not status["reachable"] or not status["model_available"]:
            return {"available": False, "status": status, "message": status["message"]}

        prompt = self._build_sast_explain_prompt(finding)
        settings = self.settings()
        try:
            async with httpx.AsyncClient(timeout=float(self.config.get("timeout", 60.0))) as client:
                response = await client.post(
                    f"{settings['base_url']}/api/generate",
                    json={
                        "model": settings["model"],
                        "system": self._SAST_EXPLAIN_SYSTEM_PROMPT,
                        "prompt": prompt,
                        "stream": False,
                        "format": "json",
                        "options": {
                            "temperature": settings["temperature"],
                            "num_ctx": settings["context_tokens"],
                            "num_predict": min(settings["max_tokens"], 220),
                        },
                    },
                )
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Local LLM SAST explain failed: {exc}")
            return {"available": False, "status": status, "message": f"Local LLM generation failed: {exc}"}

        parsed = self._parse_sast_explanation(data.get("response", ""))
        if parsed is None:
            return {"available": False, "status": status, "message": "Could not parse model output"}

        return {"available": True, "status": status, **parsed}

    _SAST_EXPLAIN_SYSTEM_PROMPT = (
        "You are a security code-review assistant. You are given one static-analysis "
        "finding: a rule ID, CWE, category, file/line, and a short code snippet. "
        "Explain in 1-3 sentences why this pattern is risky, in plain language a "
        "developer can act on. Then give a rough exploitability estimate. Be "
        "honest that this is a static pattern match, not proof of exploitability - "
        "do not claim certainty the snippet is actually reachable by an attacker. "
        "Reply with ONLY a single JSON object, no prose, no markdown fences, "
        "matching exactly this shape:\n"
        '{"explanation": "<1-3 sentences>", '
        '"exploitability": "low" | "medium" | "high", '
        '"reason": "<one sentence justifying the exploitability estimate>"}'
    )

    def _build_sast_explain_prompt(self, finding: Dict[str, Any]) -> str:
        return (
            f"Rule ID: {finding.get('rule_id')}\n"
            f"CWE: {finding.get('cwe')}\n"
            f"Category: {finding.get('category')}\n"
            f"Language: {finding.get('language')}\n"
            f"File: {finding.get('file')}\n"
            f"Line: {finding.get('line')}\n"
            f"Rule description: {finding.get('description')}\n"
            f"Code snippet: {str(finding.get('snippet', ''))[:300]}"
        )

    def _parse_sast_explanation(self, raw_text: str) -> Optional[Dict[str, Any]]:
        if not raw_text:
            return None
        match = re.search(r"\{.*\}", raw_text.strip(), re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return None

        explanation = str(parsed.get("explanation", ""))[:600]
        exploitability = str(parsed.get("exploitability", "medium")).lower().strip()
        if exploitability not in {"low", "medium", "high"}:
            exploitability = "medium"
        reason = str(parsed.get("reason", ""))[:300]

        return {"explanation": explanation, "exploitability": exploitability, "reason": reason}

    async def suggest_exploit_primitive(
        self, crash: Dict[str, Any], exploitability: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Ask the local model to propose a candidate exploitation strategy for
        a fuzzer-discovered crash, given ExploitabilityScorer's deterministic
        classification of it. Advisory text only - this method does not
        itself build or execute anything; it feeds a human/analyst decision,
        the same way judge_finding()/explain_sast_finding() enrich rather
        than replace deterministic engine output. Mirrors their call shape
        and degrade-gracefully behavior.

        Returns a dict with at least {"available": bool}; when available,
        also {"suggested_technique": str, "confidence": "low"|"medium"|"high",
        "rationale": str}.
        """
        status = await self.status()
        if not status["reachable"] or not status["model_available"]:
            return {"available": False, "status": status, "message": status["message"]}

        prompt = self._build_exploit_primitive_prompt(crash, exploitability)
        if prompt is None:
            return {"available": False, "status": status, "message": "Insufficient crash evidence to suggest a primitive"}

        settings = self.settings()
        try:
            async with httpx.AsyncClient(timeout=float(self.config.get("timeout", 60.0))) as client:
                response = await client.post(
                    f"{settings['base_url']}/api/generate",
                    json={
                        "model": settings["model"],
                        "system": self._EXPLOIT_PRIMITIVE_SYSTEM_PROMPT,
                        "prompt": prompt,
                        "stream": False,
                        "format": "json",
                        "options": {
                            "temperature": settings["temperature"],
                            "num_ctx": settings["context_tokens"],
                            "num_predict": min(settings["max_tokens"], 260),
                        },
                    },
                )
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Local LLM exploit primitive suggestion failed: {exc}")
            return {"available": False, "status": status, "message": f"Local LLM generation failed: {exc}"}

        parsed = self._parse_exploit_primitive_suggestion(data.get("response", ""))
        if parsed is None:
            return {"available": False, "status": status, "message": "Could not parse model output"}

        return {"available": True, "status": status, **parsed}

    _EXPLOIT_PRIMITIVE_SYSTEM_PROMPT = (
        "You are a binary exploitation triage assistant. You are given one crash "
        "discovered by fuzzing (crash type, faulting address, register state) "
        "along with a deterministic exploitability classification already computed "
        "by a rule-based scorer (fault type, whether the instruction pointer looked "
        "attacker-controlled, and an exploitability tier). Propose the most "
        "plausible exploitation primitive an analyst should investigate next "
        "(e.g. 'stack buffer overflow into saved return address - build a ROP "
        "chain', 'heap corruption - investigate use-after-free exploitation', "
        "'null-pointer read - likely a DoS primitive only, not memory corruption'). "
        "Be conservative and honest: if the crash's exploitability tier is "
        "probably_not_exploitable or unknown, say so plainly rather than "
        "inventing a compelling-sounding but unsupported exploitation path. You "
        "are suggesting a research direction for a human analyst, not producing "
        "a working exploit. Reply with ONLY a single JSON object, no prose, no "
        "markdown fences, matching exactly this shape:\n"
        '{"suggested_technique": "<one or two sentences>", '
        '"confidence": "low" | "medium" | "high", '
        '"rationale": "<one sentence tying the suggestion back to the crash/scorer evidence>"}'
    )

    def _build_exploit_primitive_prompt(
        self, crash: Dict[str, Any], exploitability: Dict[str, Any]
    ) -> Optional[str]:
        crash_type = crash.get("type") or crash.get("crash_type")
        address = crash.get("address_hex") or crash.get("address")
        if not crash_type and not address:
            return None

        lines = [
            f"Crash type: {crash_type}",
            f"Faulting address: {address}",
        ]
        registers = crash.get("registers")
        if isinstance(registers, dict) and registers:
            reg_summary = ", ".join(f"{k}={hex(v) if isinstance(v, int) else v}" for k, v in list(registers.items())[:12])
            lines.append(f"Registers at crash: {reg_summary}")
        if exploitability:
            lines.append(f"Scorer fault_type: {exploitability.get('fault_type')}")
            lines.append(f"Scorer controllable_pc: {exploitability.get('controllable_pc')}")
            lines.append(f"Scorer exploitability tier: {exploitability.get('exploitability')}")
            if exploitability.get("rationale"):
                lines.append(f"Scorer rationale: {exploitability['rationale']}")

        return "\n".join(lines)

    def _parse_exploit_primitive_suggestion(self, raw_text: str) -> Optional[Dict[str, Any]]:
        if not raw_text:
            return None
        match = re.search(r"\{.*\}", raw_text.strip(), re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return None

        suggested_technique = str(parsed.get("suggested_technique", ""))[:600]
        confidence = str(parsed.get("confidence", "low")).lower().strip()
        if confidence not in {"low", "medium", "high"}:
            confidence = "low"
        rationale = str(parsed.get("rationale", ""))[:400]

        return {
            "suggested_technique": suggested_technique,
            "confidence": confidence,
            "rationale": rationale,
        }
