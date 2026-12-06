"""
Rulepack manager - optional git-backed YAML rule updates.

The manager only updates local rule/template files. It never executes public
exploit code and it never sends traffic to scan targets.
"""

import asyncio
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from siorf.utils.logger import Logger


class RulePackManager:
    """Sync and expose local SIORF YAML rulepacks."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.root_dir = Path(
            self.config.get("root_dir")
            or os.getenv("SIORF_RULEPACK_ROOT", "storage/rulepacks")
        )
        self.active_dir = Path(
            self.config.get("active_dir")
            or os.getenv("SIORF_RULEPACK_ACTIVE_DIR", str(self.root_dir / "active"))
        )
        # Nuclei-schema templates (id/info/http:) used to be silently
        # discarded here because they don't match SIORF's own test:/payload:/
        # detection: schema. siorf/scanner_modules/nuclei_native.py is that
        # adapter now - real nuclei-templates (e.g. github.com/
        # projectdiscovery/nuclei-templates) published to a repo configured
        # in SIORF_RULEPACK_GIT_URLS land here instead of being dropped.
        self.active_dir_nuclei = Path(
            self.config.get("active_dir_nuclei")
            or os.getenv("SIORF_RULEPACK_ACTIVE_DIR_NUCLEI", str(self.root_dir / "active_nuclei"))
        )
        self.git_dir = Path(
            self.config.get("git_dir")
            or os.getenv("SIORF_RULEPACK_GIT_DIR", str(self.root_dir / "git"))
        )
        self.manifest_path = Path(
            self.config.get("manifest_path")
            or os.getenv("SIORF_RULEPACK_MANIFEST", str(self.root_dir / "manifest.json"))
        )

    def enabled(self) -> bool:
        value = self.config.get("sync_enabled", os.getenv("SIORF_RULEPACK_SYNC_ENABLED", "false"))
        if isinstance(value, str):
            return value.lower() == "true"
        return bool(value)

    def auto_sync_enabled(self) -> bool:
        value = self.config.get("auto_sync", os.getenv("SIORF_RULEPACK_AUTO_SYNC", "false"))
        if isinstance(value, str):
            return value.lower() == "true"
        return bool(value)

    def configured_git_urls(self) -> List[str]:
        urls = self.config.get("git_urls")
        if urls is None:
            urls = os.getenv("SIORF_RULEPACK_GIT_URLS", "")
        if isinstance(urls, str):
            return [item.strip() for item in urls.split(",") if item.strip()]
        if isinstance(urls, list):
            return [str(item).strip() for item in urls if str(item).strip()]
        return []

    async def sync(self) -> Dict[str, Any]:
        """Clone/pull configured rulepack repositories and refresh manifest."""
        return await asyncio.to_thread(self._sync_blocking)

    def _sync_blocking(self) -> Dict[str, Any]:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.active_dir.mkdir(parents=True, exist_ok=True)
        self.active_dir_nuclei.mkdir(parents=True, exist_ok=True)
        self.git_dir.mkdir(parents=True, exist_ok=True)

        result: Dict[str, Any] = {
            "enabled": self.enabled(),
            "synced_at": datetime.now(timezone.utc).isoformat(),
            "repositories": [],
            "active_dir": str(self.active_dir),
            "active_dir_nuclei": str(self.active_dir_nuclei),
            "templates": 0,
            "nuclei_templates": 0,
        }
        if not self.enabled():
            result["reason"] = "rulepack sync disabled"
            self._write_manifest(result)
            return result

        for url in self.configured_git_urls():
            repo_result = self._sync_git_repo(url)
            result["repositories"].append(repo_result)

        result["templates"] = len(list(self.active_dir.rglob("*.yaml"))) + len(list(self.active_dir.rglob("*.yml")))
        result["nuclei_templates"] = (
            len(list(self.active_dir_nuclei.rglob("*.yaml"))) + len(list(self.active_dir_nuclei.rglob("*.yml")))
        )
        self._write_manifest(result)
        return result

    def _safe_repo_name(self, url: str) -> str:
        parsed = urlparse(url)
        name = Path(parsed.path).stem if parsed.path else "rulepack"
        clean = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in name)
        return clean.strip("-") or "rulepack"

    def _git_protocol(self, url: str) -> Optional[str]:
        """The git transport a configured URL may use, or None when the URL is not acceptable."""
        if not url or url.startswith("-") or "::" in url.split("/", 1)[0] or any(ord(c) < 32 for c in url):
            return None  # option injection and "<helper>::<address>" transports run programs
        scheme = urlparse(url).scheme.lower()
        if scheme in ("https", "ssh", "git"):
            return scheme
        if re.match(r"^[\w.-]+@[\w.-]+:(?!//)", url):
            return "ssh"
        allow_local = str(self.config.get(
            "allow_local_repos", os.getenv("SIORF_RULEPACK_ALLOW_LOCAL_REPOS", "false"))).lower() == "true"
        if allow_local and (scheme == "file" or Path(url).exists()):
            return "file"
        return None

    def _sync_git_repo(self, url: str) -> Dict[str, Any]:
        repo_name = self._safe_repo_name(url)
        repo_path = self.git_dir / repo_name
        status: Dict[str, Any] = {
            "url": url,
            "name": repo_name,
            "path": str(repo_path),
            "updated": False,
            "templates_copied": 0,
        }
        try:
            protocol = self._git_protocol(url)
            if not protocol:
                status["error"] = (
                    "rulepack URL rejected: use https, ssh or git (local paths and file:// need "
                    "SIORF_RULEPACK_ALLOW_LOCAL_REPOS=true)"
                )
                return status
            # Only the URL's own transport; links in the repository are never followed.
            git = ["git", "-c", "protocol.allow=never", "-c", f"protocol.{protocol}.allow=always",
                   "-c", "core.symlinks=false", "-c", f"core.hooksPath={os.devnull}"]
            if repo_path.exists():
                command = [*git, "-C", str(repo_path), "pull", "--ff-only"]
            else:
                command = [*git, "clone", "--depth", "1", "--", url, str(repo_path)]
            completed = subprocess.run(
                command,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=int(self.config.get("git_timeout_seconds", 180)),
                check=False,
            )
            status["returncode"] = completed.returncode
            status["stdout_tail"] = completed.stdout[-1000:]
            status["stderr_tail"] = completed.stderr[-1000:]
            if completed.returncode != 0:
                status["error"] = "git sync failed"
                return status

            copied, copied_nuclei = self._publish_siorf_yaml(repo_path, repo_name)
            status["updated"] = True
            status["templates_copied"] = copied
            status["nuclei_templates_copied"] = copied_nuclei
            return status
        except Exception as exc:  # noqa: BLE001
            status["error"] = str(exc)
            self.logger.warning(f"Rulepack sync failed for {url}: {exc}")
            return status

    def _publish_siorf_yaml(self, repo_path: Path, repo_name: str) -> tuple:
        destination = self.active_dir / repo_name
        if destination.exists():
            shutil.rmtree(destination)
        destination.mkdir(parents=True, exist_ok=True)

        nuclei_destination = self.active_dir_nuclei / repo_name
        if nuclei_destination.exists():
            shutil.rmtree(nuclei_destination)
        nuclei_destination.mkdir(parents=True, exist_ok=True)

        copied = 0
        copied_nuclei = 0
        for source in list(repo_path.rglob("*.yaml")) + list(repo_path.rglob("*.yml")):
            if source.is_symlink() or not source.resolve().is_relative_to(repo_path.resolve()):
                continue  # a link could publish any file the server can read
            try:
                text = source.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            relative = source.relative_to(repo_path)

            if "test:" in text and "payload:" in text and "detection:" in text:
                # SIORF-native schema.
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
                copied += 1
            elif "info:" in text and ("http:" in text or "dns:" in text or "network:" in text or "tcp:" in text):
                # Nuclei schema (id:/info:/http: etc.) - published to the
                # separate active_dir_nuclei tree for
                # nuclei_native.py/run_nuclei_native_templates to execute
                # directly, rather than being silently dropped.
                target = nuclei_destination / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
                copied_nuclei += 1
            # Anything matching neither shape (docs, CI config, unrelated
            # YAML in the same repo) is intentionally left unpublished.
        return copied, copied_nuclei

    def _write_manifest(self, data: Dict[str, Any]) -> None:
        try:
            self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
            self.manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Failed to write rulepack manifest: {exc}")

