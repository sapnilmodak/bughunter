"""
Dockerfile Linter - static, line-by-line rule matching over an uploaded
Dockerfile's content. No image build, no daemon - pure text analysis,
mirroring siorf/code_audit/detectors.py's regex-rule-per-method shape.
"""

import re
from typing import List, Optional

from siorf.container.models import DockerfileFinding
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_FROM_RE = re.compile(r"^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
_ADD_RE = re.compile(r"^\s*ADD\s+", re.IGNORECASE)
_RUN_PIPE_SHELL_RE = re.compile(
    r"^\s*RUN\s+.*\b(curl|wget)\b.*\|\s*(sh|bash|zsh)\b", re.IGNORECASE
)
_APT_INSTALL_RE = re.compile(r"\bapt-get\s+install\b", re.IGNORECASE)
_APT_NO_RECOMMENDS_RE = re.compile(r"--no-install-recommends", re.IGNORECASE)
_APT_CLEAN_RE = re.compile(r"rm\s+-rf\s+/var/lib/apt/lists", re.IGNORECASE)
_HEALTHCHECK_RE = re.compile(r"^\s*HEALTHCHECK\b", re.IGNORECASE)
_EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)", re.IGNORECASE)
_ENV_ARG_LINE_RE = re.compile(r"^\s*(?:ENV|ARG)\s+(.*)$", re.IGNORECASE)
# Matches each KEY=VALUE (or KEY VALUE, single-var ENV form) pair within an
# ENV/ARG instruction body, so a secret is caught regardless of its position
# on a multi-variable line (`ENV FOO=bar API_KEY=sk_live_...`).
_ENV_ARG_PAIR_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*[= ]\s*(\S+)")
_SECRET_NAME_RE = re.compile(r"(key|secret|token|password|passwd)", re.IGNORECASE)
_DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}")

_SENSITIVE_PORTS = {22, 23, 2375, 2376, 3389, 5432, 3306, 6379, 27017, 9200}


class DockerfileLinter:
    """Runs all Dockerfile-lint rules over one uploaded Dockerfile's content."""

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

    def lint(self, content: str) -> List[DockerfileFinding]:
        lines = content.splitlines()
        findings: List[DockerfileFinding] = []
        findings.extend(self._check_user(lines))
        findings.extend(self._check_base_image_pinning(lines))
        findings.extend(self._check_add_vs_copy(lines))
        findings.extend(self._check_pipe_to_shell(lines))
        findings.extend(self._check_apt_hygiene(lines))
        findings.extend(self._check_healthcheck(lines))
        findings.extend(self._check_exposed_ports(lines))
        findings.extend(self._check_secrets_in_env(lines))
        return findings

    def _snippet(self, lines: List[str], idx: int) -> str:
        return lines[idx].strip()[:200] if 0 <= idx < len(lines) else ""

    def _check_user(self, lines: List[str]) -> List[DockerfileFinding]:
        """
        USER state is per build-stage, not global - a multi-stage Dockerfile
        (multiple FROM instructions) starts a fresh stage at each FROM, and
        only the FINAL stage's USER (or lack of one) determines what the
        shipped image actually runs as. An earlier stage's USER must not
        suppress a "missing USER" finding for a later stage that never sets one.
        """
        out: List[DockerfileFinding] = []
        stage_has_from = False
        stage_user: Optional[str] = None
        stage_start_line = 0

        def flush_stage() -> None:
            if stage_has_from and stage_user is None:
                out.append(DockerfileFinding(
                    rule_id="missing_user",
                    line=stage_start_line + 1, severity="medium",
                    description=(
                        "No USER instruction found in this build stage - the "
                        "container will run as root by default"
                    ),
                    snippet=self._snippet(lines, stage_start_line),
                ))

        for i, line in enumerate(lines):
            if _FROM_RE.match(line):
                flush_stage()
                stage_has_from = True
                stage_user = None
                stage_start_line = i
                continue
            m = _USER_RE.match(line)
            if m:
                stage_user = m.group(1)
                if stage_user in ("root", "0"):
                    out.append(DockerfileFinding(
                        rule_id="user_root",
                        line=i + 1, severity="high",
                        description="Image explicitly switches to the root user",
                        snippet=self._snippet(lines, i),
                    ))
        flush_stage()
        return out

    def _image_tag(self, image_ref: str) -> Optional[str]:
        """
        Extract the tag component of an image reference, correctly
        distinguishing it from a registry-host port number.

        Docker image ref grammar: [registry[:port]/]repo[:tag][@digest].
        The tag is only the part after the LAST colon in the LAST path
        segment (the part after the last '/') - a colon earlier in the ref
        (e.g. a registry port like `myregistry.example.com:5000/app`) is
        never a tag separator.
        """
        without_digest = image_ref.split("@")[0]
        last_segment = without_digest.rsplit("/", 1)[-1]
        if ":" not in last_segment:
            return None
        return last_segment.rsplit(":", 1)[-1]

    def _check_base_image_pinning(self, lines: List[str]) -> List[DockerfileFinding]:
        out: List[DockerfileFinding] = []
        for i, line in enumerate(lines):
            m = _FROM_RE.match(line)
            if not m:
                continue
            image_ref = m.group(1)
            if image_ref.lower() == "scratch":
                continue
            if _DIGEST_PIN_RE.search(image_ref):
                continue
            tag = self._image_tag(image_ref)
            if tag is None or tag == "latest":
                out.append(DockerfileFinding(
                    rule_id="unpinned_base_image",
                    line=i + 1, severity="medium",
                    description=(
                        f"Base image '{image_ref}' uses the 'latest' tag or no tag at all - "
                        "builds are not reproducible and can silently pull new CVEs"
                    ),
                    snippet=self._snippet(lines, i),
                ))
            else:
                out.append(DockerfileFinding(
                    rule_id="tag_not_digest_pinned",
                    line=i + 1, severity="info",
                    description=(
                        f"Base image '{image_ref}' is tag-pinned but not digest-pinned "
                        "(@sha256:...) - the tag can still be repointed to different content"
                    ),
                    snippet=self._snippet(lines, i),
                ))
        return out

    def _check_add_vs_copy(self, lines: List[str]) -> List[DockerfileFinding]:
        out: List[DockerfileFinding] = []
        for i, line in enumerate(lines):
            if _ADD_RE.match(line):
                out.append(DockerfileFinding(
                    rule_id="add_instead_of_copy",
                    line=i + 1, severity="low",
                    description=(
                        "ADD used where COPY would suffice - ADD's remote-URL fetch and "
                        "automatic archive extraction are a known risk vector"
                    ),
                    snippet=self._snippet(lines, i),
                ))
        return out

    def _check_pipe_to_shell(self, lines: List[str]) -> List[DockerfileFinding]:
        out: List[DockerfileFinding] = []
        for i, line in enumerate(lines):
            if _RUN_PIPE_SHELL_RE.search(line):
                out.append(DockerfileFinding(
                    rule_id="pipe_to_shell",
                    line=i + 1, severity="high",
                    description=(
                        "Remote script piped directly into a shell - the fetched content "
                        "is executed unverified (no checksum/signature check)"
                    ),
                    snippet=self._snippet(lines, i),
                ))
        return out

    def _check_apt_hygiene(self, lines: List[str]) -> List[DockerfileFinding]:
        out: List[DockerfileFinding] = []
        last_apt_install_line = -1
        for i, line in enumerate(lines):
            if not _APT_INSTALL_RE.search(line):
                continue
            last_apt_install_line = i
            if not _APT_NO_RECOMMENDS_RE.search(line):
                out.append(DockerfileFinding(
                    rule_id="apt_no_recommends_missing",
                    line=i + 1, severity="info",
                    description=(
                        "apt-get install without --no-install-recommends pulls extra "
                        "packages, increasing image size and attack surface"
                    ),
                    snippet=self._snippet(lines, i),
                ))
        full_text = "\n".join(lines)
        if last_apt_install_line >= 0 and not _APT_CLEAN_RE.search(full_text):
            out.append(DockerfileFinding(
                rule_id="apt_lists_not_cleaned",
                line=last_apt_install_line + 1, severity="info",
                description=(
                    "apt-get install found without a matching 'rm -rf /var/lib/apt/lists/*' "
                    "in the same layer - stale package index bloats every image layer"
                ),
                snippet=self._snippet(lines, last_apt_install_line),
            ))
        return out

    def _check_healthcheck(self, lines: List[str]) -> List[DockerfileFinding]:
        for line in lines:
            if _HEALTHCHECK_RE.match(line):
                return []
        return [DockerfileFinding(
            rule_id="missing_healthcheck",
            line=len(lines), severity="info",
            description="No HEALTHCHECK instruction found",
        )]

    def _check_exposed_ports(self, lines: List[str]) -> List[DockerfileFinding]:
        out: List[DockerfileFinding] = []
        for i, line in enumerate(lines):
            m = _EXPOSE_RE.match(line)
            if not m:
                continue
            for token in re.split(r"\s+", m.group(1).strip()):
                port_str = token.split("/")[0]
                if not port_str.isdigit():
                    continue
                port = int(port_str)
                if port in _SENSITIVE_PORTS:
                    out.append(DockerfileFinding(
                        rule_id="sensitive_port_exposed",
                        line=i + 1, severity="medium",
                        description=(
                            f"EXPOSE {port} - this port is commonly associated with "
                            "administrative/database services and is unusual to expose "
                            "directly from an application image"
                        ),
                        snippet=self._snippet(lines, i),
                    ))
        return out

    def _check_secrets_in_env(self, lines: List[str]) -> List[DockerfileFinding]:
        """
        ENV/ARG supports a multi-variable form on one line
        (`ENV FOO=bar API_KEY=sk_live_...`) - every KEY=VALUE pair on the
        line must be checked, not just the first token, or a secret
        declared as a later variable on the same line is missed entirely.
        """
        out: List[DockerfileFinding] = []
        for i, line in enumerate(lines):
            line_m = _ENV_ARG_LINE_RE.match(line)
            if not line_m:
                continue
            body = line_m.group(1)
            for pair_m in _ENV_ARG_PAIR_RE.finditer(body):
                var_name, var_value = pair_m.group(1), pair_m.group(2)
                if not _SECRET_NAME_RE.search(var_name):
                    continue
                if var_value.startswith("$"):
                    continue
                out.append(DockerfileFinding(
                    rule_id="possible_hardcoded_secret",
                    line=i + 1, severity="critical",
                    description=(
                        f"ENV/ARG variable '{var_name}' name suggests a credential and its "
                        "value is a literal, not a build-arg/env reference - secrets baked "
                        "into an image layer are recoverable from the image even after "
                        "later layers overwrite them"
                    ),
                    snippet=self._snippet(lines, i),
                ))
        return out
