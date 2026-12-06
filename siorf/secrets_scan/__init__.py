"""
Secrets Scan - standalone secrets detection over an uploaded repository
zip: working-tree files (any extension, including binary key/cert files
by filename) plus, if a .git directory is present, full commit history
(both loose objects and packfiles, so freshly-cloned repos are covered).

Detects cloud provider keys, private keys/certificates, database
connection strings, SaaS/API tokens, and generic high-entropy credentials.
Pure stdlib - no GitPython, no subprocess-calling the real git binary,
no network access.
"""

from siorf.secrets_scan.engine import SecretsScanEngine

__all__ = ["SecretsScanEngine"]
