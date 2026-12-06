"""
Secrets Rules - regex signatures for known credential shapes, plus a
Shannon-entropy heuristic for catching secrets that don't match a known
provider format (generic API keys, random tokens).

Every regex-matched finding redacts the secret value in its snippet
(shows only a short prefix/suffix) since the raw secret should never be
persisted in scan results or displayed in the UI.
"""

import math
import re
from typing import List, NamedTuple, Optional

from siorf.secrets_scan.models import SecretFinding


class SecretRule(NamedTuple):
    rule_id: str
    category: str
    severity: str
    confidence: str
    pattern: "re.Pattern[str]"
    description: str


def _rule(rule_id, category, severity, confidence, regex, description):
    return SecretRule(
        rule_id=rule_id, category=category, severity=severity, confidence=confidence,
        pattern=re.compile(regex), description=description,
    )


# --- Cloud provider keys ---------------------------------------------------
_CLOUD_KEY_RULES = [
    _rule(
        "aws_access_key_id", "cloud_key", "critical", "high",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        "AWS Access Key ID - grants programmatic access scoped to whatever IAM policy is attached.",
    ),
    _rule(
        "aws_secret_access_key", "cloud_key", "critical", "medium",
        r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
        "AWS Secret Access Key - paired with an Access Key ID, grants full programmatic AWS access.",
    ),
    _rule(
        "gcp_service_account_key", "cloud_key", "critical", "high",
        r"\"type\"\s*:\s*\"service_account\"",
        "Google Cloud service-account JSON key file content - grants the account's full "
        "IAM-scoped access to the GCP project.",
    ),
    _rule(
        "gcp_api_key", "cloud_key", "high", "high",
        r"\bAIza[A-Za-z0-9_\-]{35}\b",
        "Google API key (AIza-prefixed) - may grant access to Maps/Firebase/other Google APIs "
        "depending on key restrictions.",
    ),
    _rule(
        "azure_storage_key", "cloud_key", "critical", "medium",
        r"(?i)AccountKey\s*=\s*[A-Za-z0-9+/=]{80,}",
        "Azure Storage account key - grants full read/write access to the storage account.",
    ),
]

# --- Private keys & certificates -------------------------------------------
_PRIVATE_KEY_RULES = [
    _rule(
        "pem_private_key", "private_key", "critical", "high",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
        "PEM-encoded private key material - if this is a live key (not a test fixture), it "
        "grants whatever access the corresponding public key/certificate authorizes.",
    ),
    _rule(
        "pgp_private_key", "private_key", "critical", "high",
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "PGP private key block - grants decryption/signing capability for the associated identity.",
    ),
    _rule(
        "ssh_private_key_filename", "private_key", "high", "medium",
        r"(?:^|/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$",
        "File name matches the default OpenSSH private key naming convention.",
    ),
]

# --- Database / connection strings -----------------------------------------
_CONNECTION_STRING_RULES = [
    _rule(
        "postgres_connection_uri", "connection_string", "high", "high",
        r"postgres(?:ql)?://[^:\s]+:[^@\s]+@[^\s/'\"]+",
        "PostgreSQL connection URI with an embedded plaintext username/password.",
    ),
    _rule(
        "mysql_connection_uri", "connection_string", "high", "high",
        r"mysql://[^:\s]+:[^@\s]+@[^\s/'\"]+",
        "MySQL connection URI with an embedded plaintext username/password.",
    ),
    _rule(
        "mongodb_connection_uri", "connection_string", "high", "high",
        r"mongodb(?:\+srv)?://[^:\s]+:[^@\s]+@[^\s/'\"]+",
        "MongoDB connection URI with an embedded plaintext username/password.",
    ),
    _rule(
        "redis_connection_uri", "connection_string", "medium", "high",
        r"redis://[^:\s]*:[^@\s]+@[^\s/'\"]+",
        "Redis connection URI with an embedded plaintext password.",
    ),
]

# --- SaaS / third-party API tokens -----------------------------------------
_SAAS_TOKEN_RULES = [
    _rule(
        "github_token", "saas_token", "critical", "high",
        r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
        "GitHub personal access / OAuth / app token - grants API access scoped to whatever "
        "permissions were assigned when it was issued.",
    ),
    _rule(
        "slack_token", "saas_token", "high", "high",
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        "Slack API token - grants access to the workspace scoped to the token's OAuth scopes.",
    ),
    _rule(
        "stripe_key", "saas_token", "critical", "high",
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        "Stripe secret/restricted API key - a live-mode key grants real payment-processing access.",
    ),
    _rule(
        "twilio_key", "saas_token", "high", "high",
        r"\bSK[a-f0-9]{32}\b",
        "Twilio API key SID - grants access to the Twilio account scoped to the key's permissions.",
    ),
    _rule(
        "sendgrid_key", "saas_token", "high", "high",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        "SendGrid API key - grants access to send email and manage the account via the SendGrid API.",
    ),
    _rule(
        "slack_webhook", "saas_token", "medium", "high",
        r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+",
        "Slack incoming webhook URL - allows posting messages to the associated channel.",
    ),
    _rule(
        "npm_token", "saas_token", "high", "high",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        "npm access token - grants publish/access rights to the associated npm account's packages.",
    ),
    _rule(
        "openai_key", "saas_token", "critical", "high",
        r"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{20,}\b",
        "OpenAI API key - grants billable API access under the associated account.",
    ),
    _rule(
        "anthropic_key", "saas_token", "critical", "high",
        r"\bsk-ant-[A-Za-z0-9\-]{16,}\b",
        "Anthropic API key - grants billable API access under the associated account.",
    ),
]

ALL_REGEX_RULES: List[SecretRule] = (
    _CLOUD_KEY_RULES + _PRIVATE_KEY_RULES + _CONNECTION_STRING_RULES + _SAAS_TOKEN_RULES
)

# Filename-only rules (checked against the path, not line content).
_FILENAME_RULES = [r for r in _PRIVATE_KEY_RULES if r.rule_id == "ssh_private_key_filename"]
_CONTENT_RULES = [r for r in ALL_REGEX_RULES if r not in _FILENAME_RULES]

_SUSPICIOUS_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".jks", ".ppk"}

# --- Shannon entropy heuristic ----------------------------------------------
# Catches generic high-entropy tokens assigned to a credential-sounding
# variable name that no specific-provider regex above matches.
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b([A-Za-z_][A-Za-z0-9_]*(?:key|secret|token|password|passwd|credential)[A-Za-z0-9_]*)"
    r"\s*[:=]\s*[\"']([A-Za-z0-9+/_\-=]{20,100})[\"']"
)
_ENTROPY_THRESHOLD = 4.0  # bits/char; random base64/hex text is typically 4.0-6.0


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def scan_content(file_path: str, content: str) -> List[SecretFinding]:
    """Scan working-tree or blob text content for secrets. Never returns the raw secret value."""
    findings: List[SecretFinding] = []
    lines = content.splitlines()

    for i, line in enumerate(lines):
        for rule in _CONTENT_RULES:
            m = rule.pattern.search(line)
            if not m:
                continue
            secret_value = m.group(1) if m.groups() else m.group(0)
            findings.append(SecretFinding(
                rule_id=rule.rule_id, category=rule.category, file=file_path, line=i + 1,
                severity=rule.severity, description=rule.description,
                redacted_snippet=_redact(secret_value), confidence=rule.confidence,
            ))

        entropy_m = _ASSIGNMENT_RE.search(line)
        if entropy_m:
            candidate = entropy_m.group(2)
            entropy = _shannon_entropy(candidate)
            if entropy >= _ENTROPY_THRESHOLD and not any(
                f.line == i + 1 and f.file == file_path for f in findings
            ):
                findings.append(SecretFinding(
                    rule_id="high_entropy_assignment", category="high_entropy",
                    file=file_path, line=i + 1, severity="medium",
                    description=(
                        f"Credential-named variable '{entropy_m.group(1)}' assigned a "
                        f"high-entropy literal ({entropy:.1f} bits/char) - likely a real "
                        "secret rather than a placeholder, though no specific provider "
                        "signature matched."
                    ),
                    redacted_snippet=_redact(candidate), confidence="low",
                ))

    return findings


def scan_filename(file_path: str) -> Optional[SecretFinding]:
    """Filename-only checks (no content read needed) - covers binary key/cert files."""
    basename = file_path.rsplit("/", 1)[-1]
    for rule in _FILENAME_RULES:
        if rule.pattern.search(basename):
            return SecretFinding(
                rule_id=rule.rule_id, category=rule.category, file=file_path, line=0,
                severity=rule.severity, description=rule.description,
                redacted_snippet=basename, confidence=rule.confidence,
            )
    suffix = ("." + basename.rsplit(".", 1)[-1].lower()) if "." in basename else ""
    if suffix in _SUSPICIOUS_EXTENSIONS:
        return SecretFinding(
            rule_id="suspicious_key_file_extension", category="private_key", file=file_path,
            line=0, severity="medium", description=(
                f"File extension '{suffix}' commonly holds private key/certificate material "
                "(binary keystore or PEM bundle) - content was not text-scannable."
            ),
            redacted_snippet=basename, confidence="low",
        )
    return None
