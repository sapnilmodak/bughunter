"""
Container/IaC scanning - three modes:
- Dockerfile linting (static, no daemon)
- Built-image package/CVE scanning (parses a `docker save` tar export,
  matches installed OS packages against the live OSV.dev API)
- Kubernetes manifest misconfiguration + RBAC-over-permission scanning

No local/hardcoded CVE table - image scanning traces every finding back to
a live OSV.dev API response, same as siorf/sca.
"""

from siorf.container.engine import ContainerScanEngine

__all__ = ["ContainerScanEngine"]
