"""
SAST (Static Application Security Testing) - real vulnerability-class
detection over an uploaded source-code zip: SQL injection, command
injection, path traversal, SSRF, insecure deserialization, XSS sinks,
hardcoded/weak cryptography. Distinct from siorf/code_audit, which flags
mock/dummy/fabricated-verdict "honesty" patterns, not real vulnerabilities.
"""

from siorf.sast.engine import SASTEngine
from siorf.sast.semgrep_adapter import run_semgrep_scan, semgrep_available

__all__ = ["SASTEngine", "run_semgrep_scan", "semgrep_available"]
