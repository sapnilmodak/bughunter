"""
GenAI Auto-Remediation - LLM-generated code fixes.

Given a finding (file/line/snippet/description/cwe) and the current full
content of the affected file, asks a configurable LLM backend (same dual
Ollama/OpenRouter setup as siorf.attack_engine.ai_payload_generator) to
produce a corrected version of the *entire file*, plus a plain-language
explanation of what changed and why. Returning the whole file rather than a
diff is a deliberate simplicity/reliability tradeoff: applying a
model-generated unified diff correctly is its own hard problem (context
lines drifting, fuzzy matching), while a full replacement file just needs
a length-ratio sanity check before it's usable.

This module only ever *proposes* a fix - it never writes to disk or to a
repository itself. siorf/integrations/github.py's create_fix_pull_request()
is what turns a CodeFixResult into an actual PR, and that PR is always
opened for human review, never auto-merged.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx

from siorf.config import get_config
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_SYSTEM_PROMPT = (
    "You are a secure-coding assistant fixing a specific, already-confirmed vulnerability "
    "in a file from a codebase the operator owns and has authorized for remediation. You will "
    "be given the full current file content and details of one finding (vulnerability type, "
    "line number, code snippet, CWE, description). Produce a corrected version of the ENTIRE "
    "file that fixes ONLY that specific issue - preserve all unrelated code, formatting, and "
    "behavior exactly as-is. Do not refactor, rename, reformat, or 'improve' anything not "
    "required to fix the reported vulnerability. Reply with ONLY a single JSON object of the "
    'exact shape {"fixed_code": "<entire corrected file content>", "explanation": '
    '"<one paragraph explaining what changed and why it fixes the issue>"} - no markdown '
    "fences, no commentary outside the JSON."
)

_MAX_FILE_CHARS = 60_000  # keep prompt/response size bounded


@dataclass
class CodeFixResult:
    fixed_code: str
    explanation: str


class CodeFixer:
    """Generates a corrected file version for one finding via a configurable LLM backend."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        merged_cfg = get_config().get("ml.auto_remediation", {})
        merged = {**merged_cfg, **(self.config.get("auto_remediation") or {})}
        self.enabled = bool(merged.get("enabled", False))
        self.backend = str(merged.get("backend", "ollama")).lower()
        self.timeout = float(merged.get("timeout", 90.0))
        self.max_output_tokens = int(merged.get("max_output_tokens", 4000))

        self.ollama_base_url = str(merged.get("ollama_base_url", "http://localhost:11434")).rstrip("/")
        self.ollama_model = str(merged.get("ollama_model", "qwen2.5-coder:7b"))

        self.openrouter_api_key = str(merged.get("openrouter_api_key") or os.getenv("OPENROUTER_API_KEY") or "")
        self.openrouter_model = str(merged.get("openrouter_model") or os.getenv("OPENROUTER_MODEL") or "qwen/qwen-2.5-coder-32b-instruct")
        self.openrouter_base_url = str(merged.get("openrouter_base_url") or os.getenv("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1").rstrip("/")

    async def generate_fix(self, finding: Dict[str, Any], file_content: str) -> Optional[CodeFixResult]:
        """Returns a CodeFixResult, or None if disabled/unreachable/malformed
        response/the fix is implausible (e.g. drastically different length)."""
        if not self.enabled:
            return None
        if len(file_content) > _MAX_FILE_CHARS:
            logger.warning("Skipping auto-remediation: file is %d chars, over the %d cap", len(file_content), _MAX_FILE_CHARS)
            return None

        prompt = self._build_prompt(finding, file_content)
        try:
            if self.backend == "openrouter":
                raw = await self._call_openrouter(prompt)
            else:
                raw = await self._call_ollama(prompt)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Auto-remediation fix generation failed (%s backend): %s", self.backend, exc)
            return None

        result = self._parse_result(raw)
        if result is None:
            return None
        if not self._is_plausible_fix(file_content, result.fixed_code):
            logger.warning("Discarding implausible auto-remediation fix (length ratio too extreme)")
            return None
        return result

    def _build_prompt(self, finding: Dict[str, Any], file_content: str) -> str:
        compact_finding = {
            "vulnerability": finding.get("vulnerability") or finding.get("rule_id") or finding.get("type"),
            "description": finding.get("description"),
            "cwe": finding.get("cwe"),
            "line": finding.get("line"),
            "snippet": finding.get("snippet"),
            "severity": finding.get("severity"),
        }
        compact_finding = {k: v for k, v in compact_finding.items() if v}
        return (
            f"Finding:\n{json.dumps(compact_finding, ensure_ascii=False)}\n\n"
            f"Full current file content:\n{file_content}"
        )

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
                    "options": {"temperature": 0.2, "num_predict": self.max_output_tokens},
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
                    "temperature": 0.2,
                    "max_tokens": self.max_output_tokens,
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

    def _parse_result(self, raw_text: str) -> Optional[CodeFixResult]:
        if not raw_text:
            return None
        match = re.search(r"\{.*\}", raw_text.strip(), re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return None
        fixed_code = parsed.get("fixed_code") if isinstance(parsed, dict) else None
        if not isinstance(fixed_code, str) or not fixed_code.strip():
            return None
        explanation = parsed.get("explanation") if isinstance(parsed, dict) else ""
        return CodeFixResult(fixed_code=fixed_code, explanation=str(explanation or "").strip())

    def _is_plausible_fix(self, original: str, fixed: str) -> bool:
        """Cheap sanity guard against a degenerate response (empty, truncated,
        or wildly different file) - not a correctness check, just a floor."""
        if not fixed.strip():
            return False
        original_lines = max(1, original.count("\n") + 1)
        fixed_lines = fixed.count("\n") + 1
        ratio = fixed_lines / original_lines
        return 0.5 <= ratio <= 2.0
