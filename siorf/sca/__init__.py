"""
SCA (Software Composition Analysis) - dependency manifest CVE scanning.

Parses uploaded dependency manifests (requirements.txt, package.json,
package-lock.json, go.mod, pom.xml, Gemfile.lock, ...), resolves each
package/version to its OSV.dev ecosystem, and queries the real OSV.dev API
(https://osv.dev) for known vulnerabilities. No local/hardcoded CVE table -
every finding traces back to a live OSV API response.
"""

from siorf.sca.engine import SCAEngine

__all__ = ["SCAEngine"]
