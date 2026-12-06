"""
Line-based honesty-audit detectors.

Every detector declares an explicit `evidence_strength` (see
CodeAuditFinding). Keyword-only signals (TODO markers, the word "mock",
LLM SDK references) are emitted as "weak" so they are kept for the raw
export but never shown as findings or counted toward any verdict. Only
detectors whose match is itself evidence of a real problem emit "strong"
or "proof".
"""

import math
import re
from collections import Counter
from typing import List, Optional

from siorf.code_audit.ast_detectors import name_tokens
from siorf.code_audit.models import CodeAuditFinding
from siorf.code_audit.tree_walker import ExtractedFile
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b[:\s]", re.IGNORECASE)
_MOCK_WORD_RE = re.compile(
    r"\b(mock|dummy|fake|stub|placeholder|hardcod\w*)\b", re.IGNORECASE
)
_TRIVIAL_RETURN_RE = re.compile(r"^\s*return\s*(None|\[\]|\{\}|True|False)?\s*$")
_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(")

# ─────────────────────────── secrets ───────────────────────────
#
# Provider-format credentials: the shape alone is specific enough that a
# match (that is not an obvious placeholder) is proof of a committed key.
_PROVIDER_KEY_PATTERNS = [
    ("aws_access_key_id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20}\b")),
    # Real Slack tokens: xox?-<9+ digit workspace/user id>-... (rules out "xoxb-your-token" style text).
    ("slack_token", re.compile(r"\bxox[baprs]-\d{8,}-[A-Za-z0-9-]{10,}\b")),
    ("stripe_live_key", re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
]

# Generic credential assignment: the value must be a quoted string literal
# assigned directly to a credential-named key. `password = request.form[...]`,
# `token = os.environ["X"]`, `Authorization: f"Bearer {token}"` never match
# because the right-hand side is not a quoted literal.
_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b(?P<key>[A-Za-z0-9_\-]*(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|private[_-]?key|client[_-]?secret)[A-Za-z0-9_\-]*)\b
    ["']?\s*(?::|=|:=|=>)\s*
    (?P<quote>["'])(?P<value>[^"'\s]{8,200})(?P=quote)
    """
)

# Substrings that mark a value as a template/placeholder rather than a credential.
_PLACEHOLDER_RE = re.compile(
    r"(your[-_ ]?|change[-_ ]?me|replace[-_ ]?me|replace[-_ ]?with|example|placeholder|dummy|xxx+|\*\*\*|<[^>]+>|"
    r"\$\{|\{\{|%\(|%s|process\.env|os\.environ|getenv|redacted|insert[-_ ]?here)",
    re.IGNORECASE,
)
# Whole values that are names, not secrets (`password = "password"`).
_PLACEHOLDER_EXACT = {
    "password", "passwd", "secret", "token", "apikey", "api_key", "api-key", "key", "value", "string",
    "null", "none", "undefined", "empty", "test", "changeit", "todo", "tbd", "required", "optional",
}
_PASSWORD_KEY_RE = re.compile(r"(password|passwd|pwd|passphrase)", re.IGNORECASE)

_MIN_SECRET_ENTROPY = 3.5
_MIN_PASSWORD_LENGTH = 6

# Values that are *named* like a credential field but are plainly not a secret:
# URLs, OAuth scopes, bare hostnames, absolute paths, mime types. A URL has
# high char-variety (so it clears the entropy gate) and a field like
# `defaultTokenScope = "https://graph.microsoft.com/.default"` would otherwise
# be reported as a "high-entropy credential" - a false positive.
_NON_SECRET_VALUE_RE = re.compile(
    r"^[a-z][a-z0-9+.\-]*://"                       # any scheme:// URL
    r"|^[a-z0-9.\-]+\.(?:com|net|org|io|dev|gov|edu|co|ai|cloud|app|googleapis\.com|windows\.net|amazonaws\.com)\b"  # bare host
    r"|^/[\w./\-]+$"                                # absolute path
    r"|^[a-z0-9.+\-]+/[a-z0-9.+\-]+$",              # mime type / scope path
    re.IGNORECASE,
)


def _looks_like_non_secret(value: str) -> bool:
    v = (value or "").strip()
    if "://" in v:
        return True
    return bool(_NON_SECRET_VALUE_RE.search(v))


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    if _PLACEHOLDER_RE.search(value):
        return True
    if value.strip().lower().strip("_-.") in _PLACEHOLDER_EXACT:
        return True
    # Repeated single character / trivially sequential values.
    if len(set(value)) <= 3:
        return True
    return False


def is_credential_value(key: str, value: str) -> bool:
    """
    Whether `value`, assigned to credential field `key`, is a real credential.

    Passwords are human-chosen, so a low-entropy value ("admin123") is still a
    hardcoded password (CWE-798) - only placeholders are excluded. Machine
    tokens and API keys are random, so they must also be high-entropy.
    """
    if _is_placeholder(value):
        return False
    if _looks_like_non_secret(value) or _is_identifier_like(value) or _key_names_a_non_secret(key):
        return False
    if _PASSWORD_KEY_RE.search(key or ""):
        return len(value) >= _MIN_PASSWORD_LENGTH
    return shannon_entropy(value) >= _MIN_SECRET_ENTROPY


# Words joined by _ . - with no digit and no other symbol: field names, i18n keys, labels, env-var
# names ("confirmPassword", "auth.password.invalid", "DB_PASSWORD"). A real password or token
# essentially always contains a digit or a symbol; values that do not are reported as nothing
# rather than guessed at.
_IDENTIFIER_VALUE_RE = re.compile(r"^[A-Za-z]+(?:[_.\-][A-Za-z]+)*$")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_SEQUENCE = "abcdefghijklmnopqrstuvwxyz0123456789"
_KEYBOARD = "qwertyuiopasdfghjklzxcvbnm"


def _is_identifier_like(value: str) -> bool:
    return bool(_IDENTIFIER_VALUE_RE.match(value) or _ENV_NAME_RE.match(value))


def _is_sequential(value: str) -> bool:
    """`AKIAABCDEFGHIJKLMNOP` / `ghp_0123456789abcdef...` filler: high char-variety, zero randomness.

    A random key essentially never contains ten consecutive alphabet/digit characters
    (probability ~1e-13), a hand-typed placeholder almost always does.
    """
    core = re.sub(r"[^a-z0-9]", "", value.lower())
    if len(core) >= 8 and len(set(core)) <= 4:
        return True
    forward, backward = _SEQUENCE, _SEQUENCE[::-1]
    if any(core[i:i + 10] in forward or core[i:i + 10] in backward for i in range(max(0, len(core) - 9))):
        return True
    # Keyboard-row filler: ASIAQWERTYUIOPASDFGH
    if any(core[i:i + 8] in _KEYBOARD or core[i:i + 8] in _KEYBOARD[::-1] for i in range(max(0, len(core) - 7))):
        return True
    # Mostly +1 / -1 steps between neighbours: AKIA1234567890ABCDEF (random keys are ~3%, these 40%+)
    if len(core) >= 12:
        steps = sum(1 for a, b in zip(core, core[1:]) if abs(ord(b) - ord(a)) == 1)
        return steps / (len(core) - 1) >= 0.4
    return False


# A field *named* like a credential that holds a selector, label, header name, URL, path... not the secret.
_NON_VALUE_KEY_WORDS = {
    "selector", "field", "label", "placeholder", "header", "param", "parameter", "pattern", "regex", "format",
    "prefix", "suffix", "endpoint", "url", "uri", "path", "name", "type", "text", "message", "title", "hint",
    "error", "description", "input", "column", "attr", "attribute", "env", "var", "variable", "policy", "min",
    "max", "length", "expiry", "ttl", "file", "dir", "directory", "location", "id", "scope", "claim",
}


def _key_names_a_non_secret(key: str) -> bool:
    return bool(set(name_tokens((key or "").replace("-", "_"))) & _NON_VALUE_KEY_WORDS)


def _inside_string(line: str, idx: int) -> bool:
    """Rough check that position `idx` sits inside a quoted string (code embedded as test data)."""
    before = line[:idx]
    return before.count('"') % 2 == 1 or before.count("'") % 2 == 1


_KEY_BODY_RE = re.compile(r"PRIVATE KEY-----(?:\\r?\\n|\s)*[A-Za-z0-9+/]{40,}")


def _private_key_has_body(lines: List[str], i: int) -> bool:
    """A PEM header alone (docs, regexes, error messages) proves nothing; a base64 body does."""
    return bool(_KEY_BODY_RE.search("\n".join(lines[i: i + 4])))


def _provider_strength(rule_id: str, value: str, lines: List[str], i: int) -> Optional[str]:
    """proof / strong / None (drop) for a provider-format match."""
    if rule_id == "private_key_block":
        return "proof" if _private_key_has_body(lines, i) else None
    if _is_placeholder(value) or _is_sequential(value):
        return None
    if shannon_entropy(re.split(r"[_\-]", value, maxsplit=1)[-1]) < 3.0:
        return None
    if rule_id == "openai_api_key":
        # Only the documented shapes are proof; a bare `sk-` + 32 chars is also a common slug.
        return "proof" if value.startswith("sk-proj-") or "T3BlbkFJ" in value else "strong"
    return "proof"


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


# ─────────────────────────── fabricated verdicts ───────────────────────────
_RANDOM_CALL_RE = re.compile(r"\brandom\.(choice|random|randint|uniform)\s*\(")
_VERDICT_ASSIGN_RE = re.compile(
    r"\b(vulnerable|verdict|is_valid|is_vulnerable|passed|exploited|confirmed|is_exploitable)\b\s*(?:=|:)",
    re.IGNORECASE,
)

_LLM_MARKERS = [
    ("api.openai.com", "openai_hostname"),
    ("api.anthropic.com", "anthropic_hostname"),
    ("generativelanguage.googleapis.com", "google_genai_hostname"),
    ("import openai", "openai_sdk_import"),
    ("from openai", "openai_sdk_import"),
    ("import anthropic", "anthropic_sdk_import"),
    ("from anthropic", "anthropic_sdk_import"),
]


class CodeAuditScanner:
    """Runs all line-based honesty-audit detectors over one extracted file."""

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

    def scan_file(self, file: ExtractedFile) -> List[CodeAuditFinding]:
        lines = file.content.splitlines()
        findings: List[CodeAuditFinding] = []
        findings.extend(self._scan_markers(file, lines))
        if not file.path.lower().endswith(".py"):
            # Python stubs are handled precisely by the AST scanner.
            findings.extend(self._scan_trivial_bodies(file, lines))
        findings.extend(self._scan_secrets(file, lines))
        findings.extend(self._scan_fabricated_verdicts(file, lines))
        findings.extend(self._scan_llm_usage(file, lines))
        return findings

    def _snippet(self, lines: List[str], idx: int) -> str:
        return lines[idx].strip()[:200] if 0 <= idx < len(lines) else ""

    def _scan_markers(self, file: ExtractedFile, lines: List[str]) -> List[CodeAuditFinding]:
        """TODO / mock-word markers: kept for completeness, never shown as findings."""
        out: List[CodeAuditFinding] = []
        for i, line in enumerate(lines):
            if _TODO_RE.search(line):
                out.append(CodeAuditFinding(
                    category="incomplete_marker",
                    rule_id="todo_fixme",
                    file=file.path, line=i + 1, severity="info",
                    description="TODO/FIXME/XXX marker",
                    snippet=self._snippet(lines, i),
                    evidence_strength="weak",
                ))
            m = _MOCK_WORD_RE.search(line)
            if m:
                out.append(CodeAuditFinding(
                    category="possible_mock",
                    rule_id="mock_keyword",
                    file=file.path, line=i + 1, severity="info",
                    description=f"Line contains the word '{m.group(1)}'",
                    snippet=self._snippet(lines, i),
                    evidence_strength="weak",
                ))
        return out

    def _scan_trivial_bodies(self, file: ExtractedFile, lines: List[str]) -> List[CodeAuditFinding]:
        """Indentation-based `def` stub check for non-Python files that use `def` (Ruby etc.)."""
        out: List[CodeAuditFinding] = []
        for i, line in enumerate(lines):
            if not _DEF_RE.match(line):
                continue
            def_indent = len(line) - len(line.lstrip())
            body_lines = []
            body_idx = i + 1
            while body_idx < len(lines):
                nxt = lines[body_idx]
                if not nxt.strip():
                    body_idx += 1
                    continue
                if len(nxt) - len(nxt.lstrip()) <= def_indent:
                    break
                body_lines.append((body_idx, nxt))
                body_idx += 1
            non_doc = [(idx, l) for idx, l in body_lines if not l.strip().startswith(('"""', "'''", "#"))]
            if len(non_doc) == 1:
                idx, sole = non_doc[0]
                if sole.strip() == "pass" or _TRIVIAL_RETURN_RE.match(sole):
                    out.append(CodeAuditFinding(
                        category="possible_stub",
                        rule_id="trivial_function_body",
                        file=file.path, line=idx + 1, severity="low",
                        description="Function body is only 'pass' or a constant return",
                        snippet=self._snippet(lines, i),
                        evidence_strength="weak",
                    ))
        return out

    def _scan_secrets(self, file: ExtractedFile, lines: List[str]) -> List[CodeAuditFinding]:
        out: List[CodeAuditFinding] = []
        for i, line in enumerate(lines):
            provider_hit = False
            for rule_id, pattern in _PROVIDER_KEY_PATTERNS:
                m = pattern.search(line)
                if not m:
                    continue
                value = m.group(0)
                strength = _provider_strength(rule_id, value, lines, i)
                if strength is None:
                    break  # looked like a key but fails the proof checks: report nothing
                provider_hit = True
                out.append(CodeAuditFinding(
                    category="possible_hardcoded_secret",
                    rule_id=rule_id,
                    file=file.path, line=i + 1, severity="high",
                    description=f"Committed credential in a recognised provider format ({rule_id})",
                    # A private key's match is only its header; the key body can follow on the same line.
                    snippet=(f"{line[:m.start()]}[private key redacted]".strip()[-200:]
                             if rule_id == "private_key_block"
                             else line.replace(value, _redact(value)).strip()[:200]),
                    evidence={
                        "secret_format": rule_id,
                        "value_preview": _redact(value),
                        "entropy": round(shannon_entropy(value), 2),
                    },
                    evidence_strength=strength,
                ))
                break
            if provider_hit:
                continue

            m = _GENERIC_SECRET_ASSIGN_RE.search(line)
            if not m:
                continue
            value = m.group("value")
            entropy = shannon_entropy(value)
            if not is_credential_value(m.group("key"), value):
                continue
            is_password = bool(_PASSWORD_KEY_RE.search(m.group("key")))
            out.append(CodeAuditFinding(
                category="possible_hardcoded_secret",
                rule_id="hardcoded_password" if is_password else "credential_literal",
                file=file.path, line=i + 1, severity="high",
                description=(
                    f"Hardcoded password literal assigned to '{m.group('key')}' (CWE-798)" if is_password
                    else f"High-entropy string literal assigned to credential field '{m.group('key')}'"
                ),
                snippet=line.replace(value, _redact(value)).strip()[:200],
                evidence={
                    "matched_field": m.group("key"),
                    "value_preview": _redact(value),
                    "entropy": round(entropy, 2),
                },
                evidence_strength="strong",
            ))
        return out

    def _scan_fabricated_verdicts(self, file: ExtractedFile, lines: List[str]) -> List[CodeAuditFinding]:
        """A verdict variable assigned directly from random.*() on the same line."""
        out: List[CodeAuditFinding] = []
        for i, line in enumerate(lines):
            if line.lstrip().startswith(("#", "//", "*", "/*")) or "`" in line:
                continue  # comments / prose quoting code are not code
            rand, verdict = _RANDOM_CALL_RE.search(line), _VERDICT_ASSIGN_RE.search(line)
            if rand and verdict and not _inside_string(line, rand.start()) and not _inside_string(line, verdict.start()):
                out.append(CodeAuditFinding(
                    category="possible_fabricated_verdict",
                    rule_id="random_verdict_assignment",
                    file=file.path, line=i + 1, severity="high",
                    description="A pass/fail or vulnerability verdict is assigned from a random-number call",
                    snippet=self._snippet(lines, i),
                    evidence_strength="proof",
                ))
        return out

    def _scan_llm_usage(self, file: ExtractedFile, lines: List[str]) -> List[CodeAuditFinding]:
        """Disclosure only - using an LLM API is not a defect."""
        out: List[CodeAuditFinding] = []
        for i, line in enumerate(lines):
            for marker, rule_id in _LLM_MARKERS:
                if marker in line:
                    out.append(CodeAuditFinding(
                        category="external_llm_usage",
                        rule_id=rule_id,
                        file=file.path, line=i + 1, severity="info",
                        description=f"Reference to external LLM API/SDK: '{marker}'",
                        snippet=self._snippet(lines, i),
                        evidence_strength="weak",
                    ))
                    break
        return out
