"""
Directory Bruteforcer - Wordlist-based directory/path discovery
(gobuster/dirbuster style), using the shared HTTPClient.
"""

import asyncio
import os
import re
import secrets
from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from siorf.recon.models import DirectoryResult
from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_DIR_WORDLIST = [
    "/admin", "/administrator", "/backup", "/backups", "/bak", "/old",
    "/.git/", "/.git/config", "/.env", "/.svn/", "/.htaccess", "/config",
    "/config.php", "/configuration", "/uploads", "/upload", "/files",
    "/tmp", "/temp", "/logs", "/log", "/private", "/secret", "/secrets",
    "/test", "/tests", "/dev", "/debug", "/console", "/phpinfo.php",
    "/wp-admin", "/wp-content", "/wp-login.php", "/db", "/database",
    "/dump", "/sql", "/data", "/assets", "/static", "/vendor",
    "/node_modules", "/.well-known", "/robots.txt", "/sitemap.xml",
    "/.DS_Store", "/web.config", "/composer.json", "/package.json",
    "/.aws/", "/.ssh/", "/id_rsa",
]

_EXTENDED_DIR_WORDLIST = [
    "/admin/", "/admin/login", "/admin.php", "/login", "/signin", "/signup",
    "/register", "/dashboard", "/portal", "/panel", "/cpanel", "/manage",
    "/manager", "/cms", "/backend", "/secure", "/account", "/accounts",
    "/profile", "/settings", "/api", "/api/", "/api/v1", "/api/v2",
    "/graphql", "/graphiql", "/swagger", "/swagger-ui/", "/openapi.json",
    "/docs", "/api-docs", "/redoc", "/uploads/", "/upload/", "/files/",
    "/download", "/downloads", "/media", "/images", "/img", "/js", "/css",
    "/assets/", "/static/", "/public/", "/private/", "/storage/", "/cache/",
    "/backup/", "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql",
    "/database.sql", "/site.zip", "/www.zip", "/config.json", "/config.yml",
    "/config.yaml", "/settings.json", "/.env.local", "/.env.production",
    "/phpinfo", "/info.php", "/test.php", "/debug/", "/dev/", "/staging/",
    "/old/", "/new/", "/beta/", "/tmp/", "/temp/", "/logs/", "/error.log",
    "/access.log", "/vendor/", "/composer.lock", "/package-lock.json",
    "/yarn.lock", "/.git/HEAD", "/.git/index", "/.hg/", "/.bzr/",
    "/WEB-INF/web.xml", "/META-INF/", "/actuator", "/actuator/env",
    "/actuator/health", "/actuator/metrics", "/actuator/logfile",
    # VCS / source leaks
    "/.git/logs/HEAD", "/.git/logs/", "/.git/refs/", "/.gitignore", "/.gitattributes",
    "/.svn/entries", "/.svn/wc.db", "/.gitlab-ci.yml", "/.travis.yml", "/.circleci/config.yml",
    "/.github/workflows/", "/.hg/store/",
    # env / secrets variants
    "/.env.bak", "/.env.dev", "/.env.save", "/.env.old", "/.env.backup", "/.env.example",
    "/.npmrc", "/.netrc", "/.bash_history", "/.ssh/authorized_keys", "/.ssh/id_rsa.pub",
    "/.aws/credentials", "/.aws/config", "/credentials", "/credentials.json", "/secrets.json",
    "/secret.key", "/private.key", "/server.key", "/id_dsa",
    # IDE / editor / build metadata
    "/.idea/", "/.vscode/", "/.vscode/sftp.json", "/Dockerfile", "/docker-compose.yml",
    "/docker-compose.override.yml", "/.dockerignore", "/Makefile", "/Jenkinsfile",
    # DB / backup dumps
    "/backup.sql.gz", "/db_backup.sql", "/mysql.sql", "/app.sql", "/data.sql",
    "/www.tar.gz", "/site.tar.gz", "/html.zip", "/public_html.zip", "/web.zip",
    # classic exposed endpoints
    "/server-status", "/server-info", "/.well-known/security.txt", "/crossdomain.xml",
    "/clientaccesspolicy.xml", "/elmah.axd", "/trace.axd", "/phpmyadmin/", "/adminer.php",
    "/pma/", "/.DS_Store", "/Thumbs.db", "/sftp-config.json",
    # framework config / logs
    "/wp-config.php", "/wp-config.php.bak", "/wp-config.php.save", "/wp-json/wp/v2/users",
    "/web.config.bak", "/appsettings.json", "/appsettings.Development.json",
    "/storage/logs/laravel.log", "/application.log", "/app.log", "/laravel.log",
    # spring / java / swagger extras
    "/actuator/heapdump", "/actuator/beans", "/actuator/configprops", "/actuator/threaddump",
    "/actuator/mappings", "/v2/api-docs", "/v3/api-docs", "/swagger/v1/swagger.json",
    "/.well-known/openid-configuration",
]

_HIT_STATUS_CODES = {200, 301, 302, 403}
_MAX_EXTERNAL_PATHS = 100000


def _load_external_wordlist(config: Dict[str, Any]) -> List[str]:
    """Load an operator-supplied path wordlist (ffuf/seclists style) from
    config['wordlist_path'] or $SIORF_RECON_DIR_WORDLIST. One path per line;
    '#' comments and blanks skipped; a missing leading '/' is added. Capped so a
    huge list cannot exhaust memory. Returns [] when none is configured."""
    path = (config or {}).get("wordlist_path") or os.getenv("SIORF_RECON_DIR_WORDLIST")
    if not path:
        return []
    out: List[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                p = line.strip()
                if not p or p.startswith("#"):
                    continue
                out.append(p if p.startswith("/") else "/" + p)
                if len(out) >= _MAX_EXTERNAL_PATHS:
                    break
    except OSError as exc:
        logger.warning(f"External dir wordlist {path!r} not readable: {exc}")
        return []
    return out


def _fingerprint(response: Any, url: str) -> Tuple[int, str, str]:
    """(status, redirect target, body) with the requested path blanked out, so
    error pages that echo the path still compare equal."""
    path = urlparse(url).path
    names = [part for part in (path, path.strip("/"), path.strip("/").split("/")[-1]) if part]
    location = next(
        (v for k, v in (response.headers or {}).items() if k.lower() == "location"), ""
    )
    body = (response.body or b"")[:4000].decode("utf-8", errors="replace")
    for name in sorted(names, key=len, reverse=True):
        location = location.replace(name, "")
        body = body.replace(name, "")
    # Request ids, timestamps and tokens differ on every response.
    body = re.sub(r"[0-9a-fA-F]{8,}|\d+", "", body)
    return response.status_code, location, body


def _same_page(candidate: Tuple[int, str, str], baseline: Tuple[int, str, str]) -> bool:
    if candidate[:2] != baseline[:2]:
        return False
    if candidate[2] == baseline[2]:
        return True
    matcher = SequenceMatcher(None, candidate[2], baseline[2], autojunk=False)
    return matcher.quick_ratio() >= 0.95 and matcher.ratio() >= 0.95


class DirectoryBruteforcer:
    """Probes a common-directory wordlist and flags 200/301/302/403 hits."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.concurrency = int(self.config.get("subdomain_concurrency", 20))
        self.http_client = HTTPClient(config={"timeout": 10.0, "max_retries": 1})

    async def discover(self, base_url: str) -> List[DirectoryResult]:
        results: List[DirectoryResult] = []
        fingerprints: Dict[str, Tuple[int, str, str]] = {}
        seen_urls: set = set()
        semaphore = asyncio.Semaphore(self.concurrency)
        # Deep discovery: recurse into directories found at each level.
        max_depth = int(self.config.get("recursion_depth", 2))
        max_recurse_dirs = int(self.config.get("max_recurse_dirs", 12))

        async def probe(url: str, source: str) -> None:
            if url in seen_urls:
                return
            seen_urls.add(url)
            async with semaphore:
                try:
                    response = await self.http_client.get(url, allow_redirects=False)
                except Exception:
                    return
                if response.status_code in _HIT_STATUS_CODES:
                    fingerprints[url] = _fingerprint(response, url)
                    results.append(DirectoryResult(url=url, status_code=response.status_code, source=source))

        # Base + extended wordlist run by default (deep). Set extended_wordlist=False to limit.
        external = _load_external_wordlist(self.config)
        if external and self.config.get("wordlist_mode") == "replace":
            # Operator wants only their list (plus the always-useful dotfile base).
            paths = list(dict.fromkeys(_DIR_WORDLIST[:0] + external))
        else:
            paths = list(_DIR_WORDLIST)
            if self.config.get("extended_wordlist", True):
                paths.extend(p for p in _EXTENDED_DIR_WORDLIST if p not in paths)
            if external:
                seen = set(paths)
                paths.extend(p for p in external if p not in seen)

        baselines = await self._soft_404_baselines(base_url)

        def _keep(url: str) -> bool:
            return not any(_same_page(fingerprints[url], b) for b in baselines)

        def _is_dir_hit(hit: DirectoryResult) -> bool:
            p = urlparse(hit.url).path
            # a directory-looking hit worth recursing into (no file extension / trailing slash)
            return hit.status_code in (200, 301, 403) and (p.endswith("/") or "." not in p.rsplit("/", 1)[-1])

        # Level 0: the wordlist against the base.
        await asyncio.gather(*(probe(urljoin(base_url, p), "wordlist") for p in paths))
        current = [h for h in results if _keep(h.url)]

        # Levels 1..max_depth-1: recurse the wordlist under newly-found directories.
        frontier = [h for h in current if _is_dir_hit(h)][:max_recurse_dirs]
        depth = 1
        while frontier and depth < max_depth:
            before = len(results)
            roots = [h.url if h.url.endswith("/") else h.url + "/" for h in frontier]
            await asyncio.gather(*(
                probe(urljoin(root, p.lstrip("/")), "recursive")
                for root in roots for p in paths
            ))
            new_hits = [h for h in results[before:] if _keep(h.url)]
            frontier = [h for h in new_hits if _is_dir_hit(h)][:max_recurse_dirs]
            depth += 1

        await self.http_client.close()
        return [h for h in results if _keep(h.url)]

    async def _soft_404_baselines(self, base_url: str) -> List[Tuple[int, str, str]]:
        """What the server answers for paths that cannot exist, per shape
        (file, directory, dotfile) since they often differ."""
        token = secrets.token_hex(8)
        baselines: List[Tuple[int, str, str]] = []
        for path in (f"/siorf-{token}", f"/siorf-{token}/", f"/.siorf-{token}", f"/siorf-{token}.php"):
            url = urljoin(base_url, path)
            try:
                response = await self.http_client.get(url, allow_redirects=False)
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"Soft-404 baseline request failed for {url}: {exc}")
                continue
            if response.status_code in _HIT_STATUS_CODES:
                baselines.append(_fingerprint(response, url))
        return baselines
