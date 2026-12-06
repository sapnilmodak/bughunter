"""
Scan Service - Service layer for scan operations
"""

from copy import deepcopy
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urlencode
import time
from siorf.controller.orchestrator import Orchestrator
from siorf.controller.models import ScanJob, ScanState
from siorf.controller.scan_profiles import ACTIVE_SAFE_CAPS, apply_profile_gates, has_login_config, profile_name
from siorf.utils.logger import Logger
from siorf.api.utils.scan_target import normalize_scan_target
from siorf.api.services.report_service import apply_template


class ScanNotOwnedError(PermissionError):
    """Raised when a caller without visibility tries to act on a scan they don't own."""


class ScanStorageError(RuntimeError):
    """The scan store could not be read. Never to be presented as "no scans" or "no findings"."""


# Roles that can see/act on every scan regardless of who created it (org-wide
# oversight roles). Kept in sync with siorf.api.auth.rbac.Role values.
_OWNERSHIP_BYPASS_ROLES = {"admin", "auditor"}


class ScanService:
    """
    Service layer for scan operations.

    Wraps Orchestrator calls and converts between API models and internal models.
    """

    def __init__(self, orchestrator: Orchestrator):
        """
        Initialize scan service.

        Args:
            orchestrator: Orchestrator instance
        """
        self.orchestrator = orchestrator
        self.logger = Logger.get_logger(__name__)

    async def _authorize_target(self, target: str, normalized_target: str, *,
                                operation: str = "web_scan", workspace_id: Optional[str] = None):
        """Fail-closed target authorization for every scan launch.

        Replaces a bare allow-list lookup with the centralized
        ``TargetAuthorizationService``: it confirms an active, non-expired,
        non-revoked Authorized-Targets record AND applies a fail-closed IP
        policy (DNS-rebinding protection; metadata/loopback/private refused
        unless the deployment opts in via ``SIORF_TARGET_AUTH_ALLOW_*``). Local
        lab stacks set those opt-ins, so lab fixtures keep working while a
        production assessment of a rebinding/SSRF target fails closed.
        """
        from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
        from siorf.core.target_authorization import TargetAuthorizationService

        await self.orchestrator._ensure_storage()
        repo = AuthorizedTargetsRepository(self.orchestrator.storage)
        service = TargetAuthorizationService(repo)
        return await service.authorize(
            target or normalized_target, operation=operation, workspace_id=workspace_id)

    @staticmethod
    def _owner_of(job: ScanJob) -> Optional[str]:
        cfg = job.config if isinstance(getattr(job, "config", None), dict) else {}
        owner = cfg.get("_owner_user_id")
        return str(owner) if owner else None

    @staticmethod
    def _can_view(job: ScanJob, requesting_user: Optional[Dict[str, Any]]) -> bool:
        """Ownership check: bypass roles see everything; everyone else only their own scans.

        Legacy scans created before ownership tracking existed (owner is None)
        remain visible to everyone, since there is no recorded owner to enforce.
        """
        if requesting_user is None:
            return True
        role = str(requesting_user.get("role", "")).lower()
        if role in _OWNERSHIP_BYPASS_ROLES:
            return True
        owner = ScanService._owner_of(job)
        if owner is None:
            return True
        return owner == str(requesting_user.get("user_id", ""))

    @staticmethod
    def _finding_signature(finding: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
        """Create a stable identity used to merge findings from multiple stores."""
        return (
            str(finding.get("endpoint", "")),
            str(finding.get("parameter", "")),
            str(finding.get("vulnerability", finding.get("type", ""))),
            str(finding.get("method", "")),
            str(finding.get("payload", "")),
        )

    def _storage_placeholder(self, index: int) -> str:
        """Return a positional placeholder compatible with the active storage backend."""
        storage = getattr(self.orchestrator, "storage", None)
        if storage and storage.__class__.__name__ == "PostgreSQLDatabase":
            return f"${index}"
        return "?"

    async def _merged_findings(self, job: Optional[ScanJob] = None, scan_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Load canonical findings by merging in-record and separately persisted rows."""
        if job is None:
            if not scan_id:
                return []
            job = await self.get_scan(scan_id)
        if not job:
            return []

        findings: List[Dict[str, Any]] = [
            deepcopy(finding)
            for finding in (job.findings or [])
            if isinstance(finding, dict)
        ]
        existing_findings = {self._finding_signature(finding) for finding in findings}

        try:
            storage = getattr(self.orchestrator, "storage", None)
            if storage and hasattr(storage, "list_findings"):
                db_findings = await storage.list_findings(job.job_id)
                for db_finding in db_findings:
                    if not isinstance(db_finding, dict):
                        continue
                    signature = self._finding_signature(db_finding)
                    if signature in existing_findings:
                        continue
                    findings.append(deepcopy(db_finding))
                    existing_findings.add(signature)
        except Exception as e:
            self.logger.error(f"Could not retrieve findings from database: {e}")
            raise ScanStorageError(f"Could not read findings for scan {job.job_id}") from e

        return findings

    _GUIDE_FIELDS = (
        "summary", "confirm", "expected", "manual_steps", "false_positive_check",
        "impact", "fix", "request", "request_source", "response", "response_source", "safety",
    )

    @staticmethod
    def _attach_poc(finding: Dict[str, Any], job: ScanJob, full: bool = False) -> Dict[str, Any]:
        """Attach the scan's generated PoC plus a per-finding manual-verification
        guide. The finding is first normalized (vuln_class, endpoint, parameter,
        payload, captured request/response, evidence_only) so the guide and PoC
        builders produce class-specific output instead of the generic fallback.

        Both list and single views get the guide text now (it is small and makes
        every row actionable). Only the single-finding view (full=True) also
        carries the heavy multi-format PoC and the runnable exploit recipes.
        """
        enriched = ScanService._attach_generated_poc(finding, job)
        try:
            from siorf.exploitation.finding_normalizer import normalize_finding

            enriched = normalize_finding(enriched)
        except Exception as exc:  # noqa: BLE001 - never break the view over normalization
            Logger.get_logger(__name__).warning("finding normalize failed: %s", exc)
        return ScanService._ensure_manual_verification(enriched, full=full)

    @staticmethod
    def _ensure_manual_verification(finding: Dict[str, Any], full: bool = True) -> Dict[str, Any]:
        """Make sure finding['poc'] has confirm/expected/manual_steps/fix/impact.

        - No PoC at all: build one with PoCBuilder (full view) or a light guide
          shell (list view), marked source="auto_template".
        - Existing PoC: keep every field it already has; only fill the blanks.
        - full view also merges runnable exploit recipes into poc['formats'].
        Never touches poc_verified - a template/exploit recipe is a guide, not proof.
        """
        try:
            from siorf.exploitation.manual_verify import build_manual_verification

            guide = build_manual_verification(finding)
        except Exception as exc:  # noqa: BLE001 - never break the finding view over a guide
            Logger.get_logger(__name__).warning("manual verification guide failed: %s", exc)
            return finding

        poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else None
        if poc is None:
            poc = {}
            if full:
                try:
                    from siorf.exploitation.poc_builder import PoCBuilder

                    tr = finding.get("test_results") if isinstance(finding.get("test_results"), dict) else {}
                    body = tr.get("response_text") or tr.get("body") or finding.get("captured_response") or ""
                    response_data = (
                        {"status_code": tr.get("status_code") or 0, "headers": tr.get("response_headers") or {},
                         "body": body if isinstance(body, str) else str(body)}
                        if (body or tr.get("status_code")) else None
                    )
                    built = PoCBuilder().build(finding, None, response_data)
                    poc = {
                        "title": built.title, "description": built.description,
                        "formats": built.formats, "steps": built.steps, "evidence": built.evidence,
                    }
                except Exception as exc:  # noqa: BLE001
                    Logger.get_logger(__name__).warning("PoCBuilder failed, using guide only: %s", exc)
                    poc = {"title": f"{finding.get('vulnerability', 'finding')} at {finding.get('endpoint', '')}"}
            else:
                poc = {"title": f"{finding.get('vulnerability', 'finding')} at {finding.get('endpoint', '')}"}
            poc["source"] = "auto_template"

        for key in ScanService._GUIDE_FIELDS:
            if guide.get(key) and not poc.get(key):
                poc[key] = guide[key]
        poc.setdefault("false_positive_check", guide.get("false_positive_check") or [])
        poc.setdefault("vulnerability_class", guide.get("vulnerability_class") or finding.get("vuln_class"))
        poc.setdefault("destructive", False)
        if finding.get("evidence_only"):
            poc.setdefault("evidence_only", True)

        # Runnable, defanged exploit recipes - heavy view only, never for passive
        # findings. Added as extra PoC formats (the UI renders each as a tab).
        if full and not finding.get("evidence_only"):
            try:
                from siorf.exploitation.exploit_formats import build_exploit_formats

                exploit_formats, note = build_exploit_formats(finding)
                if exploit_formats:
                    formats = poc.get("formats") if isinstance(poc.get("formats"), dict) else {}
                    for name, script in exploit_formats.items():
                        formats.setdefault(name, script)
                    poc["formats"] = formats
                    if note:
                        poc.setdefault("exploit_note", note)
            except Exception as exc:  # noqa: BLE001
                Logger.get_logger(__name__).warning("exploit format build failed: %s", exc)

        finding["poc"] = poc
        return finding

    @staticmethod
    def _attach_generated_poc(finding: Dict[str, Any], job: ScanJob) -> Dict[str, Any]:
        """Copy PoC data onto a finding when the scan has generated one."""
        enriched = deepcopy(finding)
        if isinstance(enriched.get("poc"), dict):
            return enriched

        poc_results = getattr(job, "poc_results", None) or {}
        pocs = poc_results.get("pocs") if isinstance(poc_results, dict) else None
        if not isinstance(pocs, list):
            return enriched

        def _attach(poc_data: Dict[str, Any]) -> Dict[str, Any]:
            enriched["poc"] = poc_data.get("poc_data") or poc_data.get("poc")
            enriched["poc_verified"] = bool(poc_data.get("verified"))
            if poc_data.get("verification_error"):
                enriched["verification_error"] = poc_data.get("verification_error")
            return enriched

        target_signature = ScanService._finding_signature(enriched)
        for poc_data in pocs:
            if not isinstance(poc_data, dict):
                continue
            poc_finding = poc_data.get("finding")
            if poc_finding == finding:
                return _attach(poc_data)
            if isinstance(poc_finding, dict) and ScanService._finding_signature(poc_finding) == target_signature:
                return _attach(poc_data)
        return enriched

    async def get_findings_count(self, scan_id: str) -> int:
        """Count canonical findings for a scan."""
        return len(await self._merged_findings(scan_id=scan_id))

    async def replace_findings(
        self,
        scan_id: str,
        findings: List[Dict[str, Any]],
        requesting_user: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Persist a full finding list back to both the job record and findings table.

        requesting_user enforces the same ownership rule as get_scan: a caller
        without visibility into this scan cannot overwrite its findings either.
        """
        job = await self.get_scan(scan_id, requesting_user=requesting_user)
        if not job:
            return False

        normalized_findings = [
            deepcopy(finding)
            for finding in findings
            if isinstance(finding, dict)
        ]

        job.findings = normalized_findings
        job.updated_at = time.time()
        if isinstance(getattr(job, "stats", None), dict):
            job.stats["findings_count"] = len(normalized_findings)
        if isinstance(getattr(job, "progress", None), dict):
            detection = job.progress.setdefault("detection", {})
            if isinstance(detection, dict):
                detection["findings_count"] = len(normalized_findings)

        try:
            if hasattr(self.orchestrator, "_persist_job"):
                await self.orchestrator._persist_job(job)
        except Exception as e:
            self.logger.error(f"Failed to persist job findings for scan {scan_id}: {e}")
            return False

        storage = getattr(self.orchestrator, "storage", None)
        if not storage:
            return True

        try:
            delete_query = f"DELETE FROM findings WHERE job_id = {self._storage_placeholder(1)}"
            await storage.execute(delete_query, (scan_id,))
            for finding in normalized_findings:
                await storage.add_finding(scan_id, finding)
        except Exception as e:
            self.logger.error(f"Failed to persist findings table for scan {scan_id}: {e}")
            return False

        return True

    def _encrypt_auto_auth_credentials(self, user_config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Encrypt config["auth"]["username"/"password"] (mode "auto" only)
        with Fernet (siorf/utils/credential_crypto.py) before this config
        ever becomes part of a persisted ScanJob. This is the single
        interception point for the whole request lifecycle: create_scan()
        calls _build_scan_config() before orchestrator.create_scan_job()
        does its first _persist_job() write, so by the time the job reaches
        storage the credentials are already ciphertext - encrypt_credential()
        is idempotent, so a value that's already encrypted (e.g. this
        method somehow being called twice) is left unchanged rather than
        double-encrypted.

        Only "auto" mode is touched: the legacy free-form "steps"/"browser"
        auth shapes can embed a password under an arbitrary key inside
        nested step data - reliably locating "the password" in that
        generic shape isn't tractable, and that gap is pre-existing
        (unencrypted) behavior for the manual/power-user path, not a
        regression introduced here.
        """
        auth = user_config.get("auth")
        if not isinstance(auth, dict) or auth.get("mode") != "auto":
            return user_config

        from siorf.utils.credential_crypto import encrypt_credential, CredentialEncryptionError

        new_auth = dict(auth)
        try:
            for field in ("username", "password"):
                value = new_auth.get(field)
                if value:
                    new_auth[field] = encrypt_credential(str(value))
        except CredentialEncryptionError as exc:
            self.logger.error(f"Failed to encrypt auto-auth credentials: {exc}")
            raise ValueError(
                "Could not encrypt authentication credentials. Check that "
                "CREDENTIAL_ENCRYPTION_KEY is configured on the server."
            ) from exc

        return {**user_config, "auth": new_auth}

    def _build_scan_config(self, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Normalize per-scan config into an explicit scan profile.
        """
        from siorf.utils.target_context import normalize_target_context

        user_config = dict(config or {})
        # Unknown names are rejected here (ValueError), never swapped for another profile.
        named_profile = profile_name(user_config)
        if named_profile == "passive" and user_config.get("auth"):
            raise ValueError("The passive profile sends no login requests; remove the auth settings or pick another profile.")
        if named_profile == "authenticated" and not has_login_config(user_config):
            raise ValueError(
                "The authenticated profile requires auth settings: auth.mode 'auto' (username and password), "
                "auth.mode 'browser' (login_url), or auth.steps."
            )
        user_config = self._encrypt_auto_auth_credentials(user_config)
        if "target_context" in user_config:
            norm_ctx = normalize_target_context(
                user_config["target_context"]
                if isinstance(user_config.get("target_context"), dict)
                else None
            )
            if norm_ctx:
                user_config["target_context"] = norm_ctx
            else:
                user_config.pop("target_context", None)
        attack_overrides = dict(user_config.get("attack", {}) or {})
        requested_profile = named_profile or "comprehensive"

        profile_defaults = {
            "quick": {
                "max_endpoints": 25,
                "max_parameters": 5,
                "max_yaml_tests": 50,
                "intelligent_prioritization": True,
            },
            "balanced": {
                "max_endpoints": 60,
                "max_parameters": 10,
                "max_yaml_tests": 150,
                "intelligent_prioritization": True,
            },
            "comprehensive": {
                "max_endpoints": 500,
                "max_parameters": 50,
                "max_yaml_tests": 1300,
                "intelligent_prioritization": True,
                "deep_unauthenticated": True,
                "aggressive_yaml_matching": True,
                "run_unmatched_yaml_tests": True,
                "per_test_timeout_seconds": 8,
                "yaml_test_timeout_seconds": 10,
                "parameter_budget_timeout_seconds": 30,
            },
            "deep": {
                "max_endpoints": None,
                "max_parameters": None,
                "max_yaml_tests": None,
                "intelligent_prioritization": True,
                "deep_unauthenticated": True,
                "aggressive_yaml_matching": True,
                "run_unmatched_yaml_tests": True,
                "per_test_timeout_seconds": 10,
                "yaml_test_timeout_seconds": 15,
                "parameter_budget_timeout_seconds": 45,
            },
            "owasp-full": {
                "max_endpoints": None,
                "max_parameters": None,
                "max_yaml_tests": None,
                "intelligent_prioritization": True,
                "deep_unauthenticated": True,
                "aggressive_yaml_matching": True,
                "run_unmatched_yaml_tests": True,
                "per_test_timeout_seconds": 12,
                "yaml_test_timeout_seconds": 20,
                "parameter_budget_timeout_seconds": 60,
            },
        }
        profile_defaults["active-safe"] = {**ACTIVE_SAFE_CAPS, "intelligent_prioritization": True}
        profile_defaults["passive"] = profile_defaults["active-safe"]  # attack phase never runs
        profile_defaults["authenticated"] = profile_defaults["balanced"]

        defaults = profile_defaults[requested_profile]

        def _limit_value(key: str):
            raw = attack_overrides.get(key, user_config.get(key, defaults[key]))
            if raw is None:
                return None
            if isinstance(raw, str) and raw.strip().lower() in {"", "none", "null", "unlimited", "all"}:
                return None
            return int(raw)

        attack_config = {
            "profile": requested_profile,
            "max_endpoints": _limit_value("max_endpoints"),
            "max_parameters": _limit_value("max_parameters"),
            "max_yaml_tests": _limit_value("max_yaml_tests"),
            "intelligent_prioritization": attack_overrides.get(
                "intelligent_prioritization",
                user_config.get("intelligent_prioritization", defaults["intelligent_prioritization"]),
            ),
        }
        for key, value in attack_overrides.items():
            attack_config.setdefault(key, value)

        user_config["profile"] = requested_profile
        user_config["attack"] = attack_config
        if requested_profile in {"comprehensive", "deep", "owasp-full"}:
            discovery_config = {
                "deep_unauthenticated": True,
                "pre_scan_recon": True,
                "hidden_api_discovery": True,
                "directory_bruteforce": True,
                "openapi_detection_enabled": True,
                **dict(user_config.get("discovery", {}) or {}),
            }
            detection_config = {
                "required_metrics": 1,
                "min_confidence": 0.55,
                "allow_single_high_confidence": True,
                "single_signal_confidence": 0.75,
                "unknown_metric_weight": 0.2,
                "fp_filter": True,
                **dict(user_config.get("detection", {}) or {}),
            }
            user_config["deep_scan"] = True
            user_config["exploitdb_enrichment"] = True
            user_config["ai_brain"] = {
                "mode": "airgapped-local",
                "ml_prioritization": True,
                "digital_worker": True,
                "external_ai": False,
                "external_exploit_fetch": False,
                **dict(user_config.get("ai_brain", {}) or {}),
            }
            user_config["exploitation"] = {
                "exploitdb_mode": "airgapped-local",
                "public_exploit_execution": "blocked_by_default",
                **dict(user_config.get("exploitation", {}) or {}),
            }
            if requested_profile in {"deep", "owasp-full"}:
                user_config["max_scan_duration_seconds"] = None
            user_config["discovery"] = discovery_config
            user_config["detection"] = detection_config
            user_config.setdefault("enable_graphql_scan", True)
            user_config.setdefault("enable_websocket_scan", True)
        apply_profile_gates(user_config)
        return user_config
    
    async def validate_scan_config(
        self,
        target: str,
        config: Optional[Dict[str, Any]] = None,
        scope: Optional[Dict[str, Any]] = None
    ) -> tuple[bool, List[str]]:
        """
        Validate scan configuration before creating scan.
        
        Args:
            target: Target URL
            config: Scan configuration
            scope: Scope configuration
            
        Returns:
            Tuple of (is_valid, error_messages)
        """
        errors = []
        
        # Validate target URL
        from urllib.parse import urlparse
        try:
            parsed = urlparse(target)
            if not parsed.scheme or not parsed.netloc:
                errors.append("Invalid target URL")
            if parsed.scheme not in ["http", "https"]:
                errors.append("Target URL must use http or https")
        except Exception as e:
            errors.append(f"URL parsing error: {str(e)}")
        
        # Validate scope if provided
        if scope:
            if not isinstance(scope, dict):
                errors.append("Scope must be a dictionary")
        
        # Validate config
        if config:
            if not isinstance(config, dict):
                errors.append("Config must be a dictionary")
            elif isinstance(config, dict) and "target_context" in config:
                from siorf.utils.target_context import validate_target_context_block

                ok_ctx, ctx_errs = validate_target_context_block(
                    config.get("target_context")
                )
                if not ok_ctx:
                    errors.extend(ctx_errs)

        return len(errors) == 0, errors
    
    async def create_scan(
        self,
        target: str,
        config: Optional[Dict[str, Any]] = None,
        scope: Optional[Dict[str, Any]] = None,
        depth: Optional[str] = None,
        requesting_user: Optional[Dict[str, Any]] = None,
        workspace_id: Optional[str] = None,
        **_: Any,
    ) -> Tuple[ScanJob, bool]:
        """
        Create and start a new scan.

        Args:
            target: Target URL or domain
            config: Scan configuration
            scope: Scope configuration
            depth: Crawl depth
            requesting_user: Authenticated caller; stamped as the scan's owner
                so later reads/mutations can be restricted to them (plus
                admin/auditor roles, who see every scan).

        Returns:
            (ScanJob, reused_existing). Second flag is True when an active scan
            already existed for this target and that job is returned instead of creating a new one.
        """
        # Validate configuration
        is_valid, errors = await self.validate_scan_config(target, config, scope)
        if not is_valid:
            raise ValueError(f"Invalid scan configuration: {', '.join(errors)}")

        normalized_target = normalize_scan_target(target)
        try:
            decision = await self._authorize_target(
                target, normalized_target, operation="web_scan", workspace_id=workspace_id)
        except Exception as exc:
            self.logger.error(f"Authorized target check failed for {normalized_target}: {exc}", exc_info=True)
            raise ValueError("Could not verify authorized target allow-list. Please check backend logs.") from exc
        if not decision.allowed:
            # Transient/empty DNS is NOT a hard denial: the registry already
            # vouched for this host, and the request simply fails to connect if
            # the name is truly dead. This preserves prior behavior (a
            # registered-but-unresolvable host could still be launched) while
            # the real fail-closed wins below (SSRF/rebinding, internal-IP
            # literals, unlisted targets) still apply.
            if decision.code in ("resolution_failed", "resolution_empty"):
                self.logger.warning(
                    "Target %s is authorized but could not be resolved at launch (%s): %s. "
                    "Proceeding; the scan will fail to connect if the name is unresolvable.",
                    normalized_target, decision.code, decision.reason,
                )
            elif decision.code == "not_authorized":
                raise ValueError(
                    f"{normalized_target} is not in Authorized Targets. Add it to the engagement allow-list before scanning."
                )
            else:
                if decision.code in ("ip_policy", "dns_rebinding") and decision.matched_record is not None:
                    # Registered in the allow-list but refused by the fail-closed
                    # IP policy - almost always an internal lab target with the
                    # opt-in not enabled. Point the operator at the exact switch.
                    self.logger.warning(
                        "Target %s is in Authorized Targets but refused by the IP policy (%s): %s. "
                        "If this is an internal/lab target, enable SIORF_TARGET_AUTH_ALLOW_LOOPBACK / "
                        "SIORF_TARGET_AUTH_ALLOW_PRIVATE for this deployment.",
                        normalized_target, decision.code, decision.reason,
                    )
                raise ValueError(f"{normalized_target} refused by target authorization: {decision.reason}")

        try:
            from siorf.config import get_config

            cfg = get_config()
            max_per = int(cfg.get("scans.max_concurrent_per_target", 1) or 1)
        except Exception:
            max_per = 1
        if max_per > 0 and normalized_target:
            active = await self.orchestrator.count_active_scans_for_target(normalized_target)
            if active >= max_per:
                existing = await self.orchestrator.get_active_job_for_target(normalized_target)
                if existing and not self._can_view(existing, requesting_user):
                    # Handing it back would disclose another user's scan id, state and progress.
                    raise ValueError(
                        "Another user already has an active scan for this target. "
                        "Wait for it to finish before starting a new one."
                    )
                if existing:
                    self.logger.info(
                        "Returning existing active scan for target (idempotent): %s",
                        existing.job_id,
                    )
                    from siorf.billing.entitlements import release_current

                    await release_current()  # no new scan, so nothing is taken from the plan quota
                    return (existing, True)
                raise ValueError(
                    "An active scan already exists for this target but could not be resolved. "
                    "Wait a moment, cancel the other scan, or raise scans.max_concurrent_per_target in config."
                )

        # Merge config
        job_config = self._build_scan_config(config)
        if scope:
            job_config["scope"] = scope
        if depth:
            job_config["depth"] = depth
        if requesting_user and requesting_user.get("user_id"):
            job_config["_owner_user_id"] = str(requesting_user["user_id"])

        # Create scan job (store normalized target for deduplication consistency)
        job = await self.orchestrator.create_scan_job(target=normalized_target, config=job_config)
        
        # Start scan
        await self.orchestrator.start_scan(job.job_id)
        
        return (job, False)
    
    async def get_scan(
        self,
        scan_id: str,
        requesting_user: Optional[Dict[str, Any]] = None,
    ) -> Optional[ScanJob]:
        """
        Get scan by ID.

        Args:
            scan_id: Scan job ID
            requesting_user: Authenticated caller. When provided, a scan owned
                by a different user is treated as not found (404, not 403,
                to avoid confirming the ID exists to someone without access) —
                unless the caller has an ownership-bypass role (admin/auditor).

        Returns:
            ScanJob or None if not found / not visible to this caller
        """
        try:
            job = await self.orchestrator.get_job_status(scan_id)
        except Exception as e:
            self.logger.error(f"Failed to get scan {scan_id}: {e}")
            return None
        if job and not self._can_view(job, requesting_user):
            return None
        return job

    async def _get_owned_scan_or_raise(
        self,
        scan_id: str,
        requesting_user: Optional[Dict[str, Any]],
    ) -> ScanJob:
        """Fetch a scan for a mutating operation, enforcing ownership.

        Raises ValueError (mapped to 404 by routers, matching the existing
        not-found contract) if the scan doesn't exist or isn't visible to
        the caller, so pause/resume/cancel can't be used to probe or act on
        another user's scan.
        """
        job = await self.orchestrator.get_job_status(scan_id)
        if not job or not self._can_view(job, requesting_user):
            raise ValueError(f"Job {scan_id} not found")
        return job
    
    @staticmethod
    def _normalize_status_filter(status: Optional[str]) -> Optional[List[str]]:
        """Parse comma-separated state list; only known ScanState values allowed."""
        if not status or not str(status).strip():
            return None
        allowed = {
            "pending",
            "running",
            "paused",
            "completed",
            "failed",
            "cancelled",
        }
        parts = [p.strip().lower() for p in str(status).split(",") if p.strip()]
        out = [p for p in parts if p in allowed]
        return out or None

    async def list_scans(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        target_contains: Optional[str] = None,
        created_after: Optional[float] = None,
        created_before: Optional[float] = None,
        requesting_user: Optional[Dict[str, Any]] = None,
        workspace_id: Optional[str] = None,
    ) -> Tuple[List[ScanJob], int]:
        """
        List scans with optional filtering and return total count for pagination.

        ``status`` may be comma-separated (e.g. ``running,completed``).

        When ``requesting_user`` lacks an ownership-bypass role (admin/auditor),
        results are restricted to scans they own; pagination/total are computed
        after that filter so ``total`` reflects what the caller can actually see.

        When ``workspace_id`` is set, only scans stamped for that workspace are returned.

        Returns:
            (jobs page, total matching filters)
        """
        try:
            state_list = self._normalize_status_filter(status)
            bypass = requesting_user is None or str(requesting_user.get("role", "")).lower() in _OWNERSHIP_BYPASS_ROLES

            if bypass and not workspace_id:
                total = await self.orchestrator.count_jobs(
                    states=state_list,
                    target_contains=target_contains,
                    created_after=created_after,
                    created_before=created_before,
                )
                jobs = await self.orchestrator.get_all_jobs(
                    states=state_list,
                    limit=limit,
                    offset=offset,
                    target_contains=target_contains,
                    created_after=created_after,
                    created_before=created_before,
                )
                return jobs, total

            # Ownership and/or workspace filter: load then filter in-memory
            # (ownership lives in config JSON; workspace may be column or config).
            try:
                all_jobs = await self.orchestrator.get_all_jobs(
                    states=state_list,
                    limit=None,
                    offset=None,
                    target_contains=target_contains,
                    created_after=created_after,
                    created_before=created_before,
                    workspace_id=workspace_id,
                )
            except TypeError:
                all_jobs = await self.orchestrator.get_all_jobs(
                    states=state_list,
                    limit=None,
                    offset=None,
                    target_contains=target_contains,
                    created_after=created_after,
                    created_before=created_before,
                )

            def _job_workspace(j: ScanJob) -> Optional[str]:
                cfg = getattr(j, "config", None) or {}
                if isinstance(cfg, dict) and cfg.get("_workspace_id"):
                    return str(cfg["_workspace_id"])
                ws = getattr(j, "workspace_id", None)
                return str(ws) if ws else None

            filtered: List[ScanJob] = []
            for j in all_jobs:
                if workspace_id:
                    jws = _job_workspace(j)
                    if jws != str(workspace_id):
                        continue
                if not bypass and not self._can_view(j, requesting_user):
                    continue
                filtered.append(j)
            total = len(filtered)
            return filtered[offset:offset + limit], total
        except Exception as e:
            self.logger.error(f"Failed to list scans: {e}")
            raise ScanStorageError("Could not list scans") from e

    async def pause_scan(self, scan_id: str, requesting_user: Optional[Dict[str, Any]] = None) -> None:
        """Pause a running scan."""
        try:
            await self._get_owned_scan_or_raise(scan_id, requesting_user)
            await self.orchestrator.pause_scan(scan_id)
        except ValueError:
            raise
        except Exception as e:
            self.logger.error(f"Failed to pause scan {scan_id}: {e}")
            raise

    async def resume_scan(self, scan_id: str, requesting_user: Optional[Dict[str, Any]] = None) -> None:
        """Resume a paused scan."""
        try:
            await self._get_owned_scan_or_raise(scan_id, requesting_user)
            await self.orchestrator.resume_scan(scan_id)
        except ValueError:
            raise
        except Exception as e:
            self.logger.error(f"Failed to resume scan {scan_id}: {e}")
            raise

    async def cancel_scan(self, scan_id: str, requesting_user: Optional[Dict[str, Any]] = None) -> None:
        """Cancel a scan."""
        try:
            await self._get_owned_scan_or_raise(scan_id, requesting_user)
            await self.orchestrator.cancel_scan(scan_id)
        except ValueError:
            raise
        except Exception as e:
            self.logger.error(f"Failed to cancel scan {scan_id}: {e}")
            raise

    async def delete_scan(self, scan_id: str, requesting_user: Optional[Dict[str, Any]] = None) -> bool:
        """Permanently remove a scan record (distinct from cancel, which only stops a run).

        Returns True if a record was deleted, False if it didn't exist / wasn't visible.
        """
        job = await self.orchestrator.get_job_status(scan_id)
        if not job or not self._can_view(job, requesting_user):
            return False
        storage = getattr(self.orchestrator, "storage", None)
        if storage is None or not hasattr(storage, "delete_job"):
            raise ScanStorageError("Scan store does not support deletion")
        return await storage.delete_job(scan_id)
    
    async def get_findings(
        self,
        scan_id: str,
        severity: Optional[str] = None,
        vuln_type: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        requesting_user: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get findings for a scan.

        Args:
            scan_id: Scan job ID
            severity: Optional severity filter
            vuln_type: Optional vulnerability type filter
            limit: Maximum number of results
            offset: Offset for pagination
            requesting_user: Authenticated caller; findings for a scan the
                caller doesn't own are treated as not found, same as get_scan.

        Returns:
            List of findings
        """
        try:
            # Not get_scan(): that reports a storage failure as "no such scan".
            job = await self.orchestrator.get_job_status(scan_id)
            if not job or not self._can_view(job, requesting_user):
                return []
            findings = await self._merged_findings(job=job)
            findings = [self._attach_poc(finding, job) for finding in findings]

            # Apply filters
            if severity:
                findings = [f for f in findings if f.get("severity", "").lower() == severity.lower()]
            
            if vuln_type:
                findings = [
                    f for f in findings
                    if f.get("vulnerability", f.get("type", "")).lower() == vuln_type.lower()
                ]
            
            # Apply pagination
            return findings[offset:offset + limit]
        except Exception as e:
            self.logger.error(f"Failed to get findings for scan {scan_id}: {e}")
            raise ScanStorageError(f"Could not read findings for scan {scan_id}") from e

    async def get_scan_events(
        self,
        scan_id: str,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Get timeline events for a scan."""
        try:
            if hasattr(self.orchestrator, "storage") and hasattr(self.orchestrator.storage, "list_events"):
                return await self.orchestrator.storage.list_events(scan_id, limit=limit, offset=offset)
        except Exception as e:
            self.logger.debug(f"Failed to load events for scan {scan_id}: {e}")
        return []

    async def get_scan_detail(
        self,
        scan_id: str,
        requesting_user: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Build a rich scan detail payload for the detail page."""
        job = await self.get_scan(scan_id, requesting_user=requesting_user)
        if not job:
            return None

        findings = await self.get_findings(scan_id, limit=500, offset=0, requesting_user=requesting_user)
        timeline = await self.get_scan_events(scan_id, limit=200, offset=0)

        progress = job.progress or {}
        stats = job.stats or {}
        discovery_progress = progress.get("discovery", {})
        attack_progress = progress.get("attack", {})
        detection_progress = progress.get("detection", {})
        exploitation_progress = progress.get("exploitation", {})

        discovered_endpoints = stats.get("discovered_endpoints") or discovery_progress.get("sample_endpoints") or []
        tested_endpoints = stats.get("tested_endpoints") or attack_progress.get("queued_endpoints") or []

        if not discovered_endpoints and findings:
            fallback_endpoints: List[Dict[str, Any]] = []
            seen = set()
            for finding in findings:
                endpoint = str(finding.get("endpoint") or job.target)
                method = str(finding.get("method", "GET")).upper()
                key = (method, endpoint)
                if key in seen:
                    continue
                seen.add(key)
                fallback_endpoints.append({
                    "url": endpoint,
                    "method": method,
                    "parameters": [finding.get("parameter")] if finding.get("parameter") else [],
                    "parameter_count": 1 if finding.get("parameter") else 0,
                    "context": "finding",
                    "source": "finding",
                    "priority": None,
                })
            discovered_endpoints = fallback_endpoints

        if not tested_endpoints:
            tested_endpoints = discovered_endpoints[:]

        phases = [
            {
                "key": "discovery",
                "label": "Discovery",
                "status": discovery_progress.get("status", "pending"),
                "summary": f"{stats.get('endpoints_discovered', discovery_progress.get('endpoints_found', 0))} endpoints discovered",
            },
            {
                "key": "attack",
                "label": "Attack",
                "status": attack_progress.get("status", "pending"),
                "summary": f"{stats.get('tests_executed', attack_progress.get('tests_executed', 0))} tests executed",
            },
            {
                "key": "detection",
                "label": "Detection",
                "status": detection_progress.get("status", "pending"),
                "summary": f"{stats.get('findings_count', detection_progress.get('findings_count', 0))} findings validated",
            },
            {
                "key": "exploitation",
                "label": "Exploitation",
                "status": exploitation_progress.get("status", "pending"),
                "summary": f"{stats.get('pocs_generated', exploitation_progress.get('pocs_generated', 0))} PoCs generated",
            },
            {
                "key": "reporting",
                "label": "Reporting",
                "status": progress.get("reporting", {}).get("status", "pending"),
                "summary": "Report generation state",
            },
        ]

        severity_breakdown: Dict[str, int] = {}
        for finding in findings:
            severity = str(finding.get("severity", "unknown")).lower()
            severity_breakdown[severity] = severity_breakdown.get(severity, 0) + 1

        endpoint_traces: Dict[str, List[Dict[str, Any]]] = {}
        for index, finding in enumerate(findings):
            endpoint_url = str(finding.get("endpoint") or job.target)
            method = str(finding.get("method", "GET")).upper()
            parameter = finding.get("parameter")
            payload = finding.get("payload", "")
            test_results = finding.get("test_results", {}) if isinstance(finding.get("test_results"), dict) else {}
            evidence = finding.get("evidence", {}) if isinstance(finding.get("evidence"), dict) else {}
            response_text = test_results.get("response_text") or test_results.get("body") or finding.get("response_text") or ""
            if isinstance(response_text, bytes):
                response_text = response_text.decode("utf-8", errors="ignore")
            elif not isinstance(response_text, str):
                response_text = str(response_text or "")

            response_status = (
                test_results.get("status_code")
                or evidence.get("response_status")
                or test_results.get("response_status")
            )
            request_url = endpoint_url
            if method == "GET" and parameter and payload:
                try:
                    request_url = f"{endpoint_url}?{urlencode({str(parameter): str(payload)})}"
                except Exception:
                    request_url = endpoint_url

            trace = {
                "finding_index": index,
                "finding_id": f"{scan_id}_{index}",
                "vulnerability": finding.get("vulnerability", finding.get("type", "unknown")),
                "severity": finding.get("severity", "medium"),
                "confidence": finding.get("confidence", 0.0),
                "parameter": parameter,
                "payload": payload,
                "request": {
                    "method": method,
                    "url": request_url,
                    "headers": test_results.get("request_headers") or test_results.get("headers") or {},
                    "body": test_results.get("request_body") or (payload if method != "GET" and payload else ""),
                },
                "response": {
                    "status_code": response_status,
                    "headers": test_results.get("response_headers") or {},
                    "body": response_text[:4000],
                },
                "evidence": evidence,
            }
            endpoint_traces.setdefault(endpoint_url, []).append(trace)

        cfg = job.config or {}
        tc = cfg.get("target_context")
        if not isinstance(tc, dict) or not tc:
            tc = None

        return {
            "job_id": job.job_id,
            "target": job.target,
            "state": job.state.value,
            "created_at": job.created_at,
            "updated_at": job.updated_at,
            "progress": progress,
            "stats": stats,
            "target_context": tc,
            "findings_count": len(findings),
            "findings": findings,
            "phases": phases,
            "timeline": list(reversed(timeline)),
            "discovery": {
                "pages": stats.get("crawled_pages", progress.get("discovery", {}).get("sample_pages", [])),
                "pages_crawled": progress.get("discovery", {}).get("pages_crawled", 0),
            },
            "endpoints": {
                "discovered": discovered_endpoints,
                "tested": tested_endpoints,
                "current": attack_progress.get("current_endpoint_details"),
                "current_url": attack_progress.get("current_endpoint"),
                "total_discovered": stats.get("endpoints_discovered", len(discovered_endpoints)),
                "total_tested": stats.get("tested_endpoints_total", len(tested_endpoints)),
                "methods": stats.get("endpoint_methods", {}),
                "sources": stats.get("endpoint_sources", {}),
            },
            "coverage": {
                "tests_executed": stats.get("tests_executed", attack_progress.get("tests_executed", 0)),
                "total_tests": stats.get("total_tests", 0),
                "findings_count": len(findings),
                "severity_breakdown": severity_breakdown,
            },
            "endpoint_traces": endpoint_traces,
            "ai_scan_review": stats.get("ai_scan_review") or {},
            "pocx_pack": (job.poc_results or {}).get("pocx_pack") if isinstance(job.poc_results, dict) else None,
            "pocx_summary": stats.get("pocx_pack") or {},
        }
    
    async def get_finding(
        self,
        scan_id: str,
        finding_index: int,
        requesting_user: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Get a specific finding by index.

        Args:
            scan_id: Scan job ID
            finding_index: Finding index in findings list
            requesting_user: Authenticated caller; enforces the same
                ownership rule as get_scan/get_findings.

        Returns:
            Finding dict or None
        """
        try:
            job = await self.get_scan(scan_id, requesting_user=requesting_user)
            if not job:
                return None

            findings = await self._merged_findings(job=job)
            if 0 <= finding_index < len(findings):
                return self._attach_poc(findings[finding_index], job, full=True)

            return None
        except Exception as e:
            self.logger.error(f"Failed to get finding {finding_index} for scan {scan_id}: {e}")
            return None
    
    async def generate_report(
        self,
        scan_id: str,
        format_type: str = "html",
        requesting_user: Optional[Dict[str, Any]] = None,
        template: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Generate report for a scan.

        Args:
            scan_id: Scan job ID
            format_type: Report format (html, json, markdown, pdf)
            requesting_user: Authenticated caller; enforces the same
                ownership rule as get_scan.
            template: Validated report template configuration (see report_service).

        Returns:
            Generated report string
        """
        try:
            job = await self.get_scan(scan_id, requesting_user=requesting_user)
            if not job:
                raise ValueError(f"Scan {scan_id} not found")
            
            # If report already generated, return it (the cached copy is the untemplated one)
            if job.report and format_type == "html" and template is None:
                return job.report
            
            # Generate new report
            from siorf.reporting import ReportGenerator
            
            report_config = self.orchestrator.config.get("reporting", {})
            report_generator = ReportGenerator(config=report_config)
            
            scan_info = {
                "target": job.target,
                "job_id": job.job_id,
                "start_time": job.stats.get("start_time") if job.stats else None,
                "end_time": job.stats.get("end_time") if job.stats else None,
                "duration": job.stats.get("duration") if job.stats else None
            }
            findings = await self._merged_findings(job=job)
            pocs = job.poc_results.get("pocs", []) if job.poc_results else None
            if template is not None:
                findings = apply_template(findings, template)
                if not template.get("include_pocs", True):
                    pocs = None

            report = report_generator.generate(
                findings=findings,
                pocs=pocs,
                scan_info=scan_info,
                format_type=format_type
            )
            
            # Store report if HTML
            if format_type == "html" and template is None:
                job.report = report
            
            return report
        except ValueError:
            raise
        except Exception as e:
            self.logger.error(f"Failed to generate report for scan {scan_id}: {e}")
            raise RuntimeError(f"Failed to generate report: {str(e)}") from e

    async def generate_report_download(
        self,
        scan_id: str,
        format_type: str = "pdf",
        requesting_user: Optional[Dict[str, Any]] = None,
        template: Optional[Dict[str, Any]] = None,
    ) -> tuple[bytes, str, str]:
        """Generate downloadable report bytes with a professional Anaveshak layout."""
        try:
            job = await self.get_scan(scan_id, requesting_user=requesting_user)
            if not job:
                raise ValueError(f"Scan {scan_id} not found")

            from siorf.reporting import ReportGenerator

            report_config = self.orchestrator.config.get("reporting", {})
            report_generator = ReportGenerator(config=report_config)
            findings = await self._merged_findings(job=job)
            pocs = job.poc_results.get("pocs", []) if job.poc_results else []
            if template is not None:
                findings = apply_template(findings, template)
                if not template.get("include_pocs", True):
                    pocs = []
            scan_info = {
                "target": job.target,
                "job_id": job.job_id,
                "start_time": job.stats.get("start_time") if job.stats else None,
                "end_time": job.stats.get("end_time") if job.stats else None,
                "duration": job.stats.get("duration") if job.stats else None,
            }

            fmt = (format_type or "pdf").lower()
            if fmt == "pdf":
                summary = {
                    "targets_scanned": 1,
                    "total_findings": len(findings),
                    "critical_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical"),
                    "high_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "high"),
                    "medium_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "medium"),
                    "low_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "low"),
                }
                data = {
                    "target": job.target,
                    "scan_info": scan_info,
                    "findings": findings,
                    "pocs": pocs,
                    "summary": summary,
                }
                content = report_generator.pdf_exporter.export_to_pdf_bytes(data)
                return content, "application/pdf", "pdf"

            content = report_generator.generate(
                findings=findings,
                pocs=pocs,
                scan_info=scan_info,
                format_type="json" if fmt == "json" else "html" if fmt == "html" else "markdown",
            )
            media_type = {
                "json": "application/json",
                "markdown": "text/markdown",
                "md": "text/markdown",
                "html": "text/html",
            }.get(fmt, "text/html")
            ext = "md" if fmt == "markdown" else fmt
            return content.encode("utf-8"), media_type, ext
        except ValueError:
            raise
        except Exception as e:
            self.logger.error(f"Failed to generate report download for {scan_id}: {e}")
            raise RuntimeError(f"Failed to generate report download: {str(e)}") from e
    
    async def get_system_status(self) -> Dict[str, Any]:
        """
        Get system status.
        
        Returns:
            System status dictionary
        """
        all_jobs = await self.orchestrator.get_all_jobs()
        active_jobs = [j for j in all_jobs if j.state == ScanState.RUNNING]
        
        # Get worker pool stats if available
        worker_stats = {}
        if hasattr(self.orchestrator, 'worker_pool') and self.orchestrator.worker_pool:
            worker_stats = self.orchestrator.worker_pool.get_stats()
        
        # Calculate totals from canonical findings so dashboard numbers match findings APIs.
        total_findings = 0
        for job in all_jobs:
            total_findings += len(await self._merged_findings(job=job))
        
        return {
            "active_scans": len(active_jobs),
            "queue_size": len(self.orchestrator.job_queue.jobs) if hasattr(self.orchestrator, 'job_queue') else 0,
            "worker_stats": worker_stats,
            "total_scans": len(all_jobs),
            "total_findings": total_findings
        }
