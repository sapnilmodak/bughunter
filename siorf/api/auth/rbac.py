"""
Role-Based Access Control (RBAC) system.

Defines roles, permissions, and decorators for enforcing access control.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, List, Dict, Optional, Set, Tuple

from fastapi import HTTPException, status

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


async def enforce_workspace(
    user: Dict[str, Any],
    workspace_id: Optional[str],
    db: Any = None,
) -> Optional[str]:
    """
    Enforce tenant isolation for a workspace context.

    - Returns None when workspace_id is absent/blank (no workspace scope requested).
    - Platform admins bypass membership checks.
    - Otherwise requires an active workspace_members row for the user.

    Raises HTTPException 403 when the user is not a member.
    """
    if workspace_id is None:
        return None
    normalized = str(workspace_id).strip()
    if not normalized:
        return None

    if str(user.get("role", "")).lower() == "admin":
        return normalized

    if db is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database required for workspace enforcement",
        )

    user_id = str(user.get("user_id") or "")
    membership = await db.fetchone(
        """
        SELECT workspace_id, user_id, role FROM workspace_members
        WHERE workspace_id = ? AND user_id = ?
        """,
        (normalized, user_id),
    )
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a member of this workspace",
        )
    return normalized


@dataclass(frozen=True)
class TenantScope:
    """The workspace a request acts in, after its membership was checked.

    A row belongs to the scope when it carries that workspace id. Rows with no
    workspace (created before tenant isolation) are visible to platform
    administrators only.
    """

    workspace_id: str
    is_admin: bool = False

    def allows(self, row_workspace_id: Optional[str]) -> bool:
        if not row_workspace_id:
            return self.is_admin
        return row_workspace_id == self.workspace_id

    def sql(self, column: str = "tenant_workspace_id") -> Tuple[str, tuple]:
        """WHERE fragment and its parameters; ``column`` must be a literal from code."""
        if self.is_admin:
            return f"({column} = ? OR {column} IS NULL)", (self.workspace_id,)
        return f"{column} = ?", (self.workspace_id,)


async def require_tenant_scope(
    user: Dict[str, Any],
    header_workspace_id: Any,
    query_workspace_id: Any,
    db: Any,
) -> TenantScope:
    """``X-Workspace-Id`` header (or ``workspace_id`` query) -> checked TenantScope.

    422 when neither names a workspace, 403 when the user is not a member of it.
    """
    # Non-strings are the untouched Header()/Query() defaults of a direct call.
    named = [v.strip() for v in (header_workspace_id, query_workspace_id) if isinstance(v, str) and v.strip()]
    workspace_id = await enforce_workspace(user, named[0] if named else None, db=db)
    if not workspace_id:
        raise HTTPException(
            status_code=422,
            detail="A workspace is required: send workspace_id or the X-Workspace-Id header",
        )
    return TenantScope(workspace_id, str(user.get("role", "")).lower() == "admin")


async def check_workspace_scan_quota(db: Any, workspace_id: str) -> None:
    """
    Enforce workspace_quotas.max_scans when a row exists for the workspace.

    No quota row means unlimited (skeleton default). Raises 403 when exceeded.
    """
    quotas = await db.fetchone(
        "SELECT max_scans, max_users FROM workspace_quotas WHERE workspace_id = ?",
        (workspace_id,),
    )
    if not quotas:
        return

    max_scans = quotas.get("max_scans")
    if max_scans is None:
        return
    try:
        max_scans_int = int(max_scans)
    except (TypeError, ValueError):
        return
    if max_scans_int < 0:
        return

    row = await db.fetchone(
        "SELECT COUNT(*) AS c FROM scan_jobs WHERE workspace_id = ?",
        (workspace_id,),
    )
    current = int((row or {}).get("c") or 0)
    if current >= max_scans_int:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Workspace scan quota exceeded ({current}/{max_scans_int})",
        )


class Role(str, Enum):
    """User roles in the system."""
    ADMIN = "admin"
    CISO = "ciso"          # security governance: owns authorized-target scope approval/revocation
    OPERATOR = "operator"
    AUDITOR = "auditor"
    VIEWER = "viewer"


class Permission(str, Enum):
    """System permissions."""
    # Scans
    SCANS_CREATE = "scans:create"
    SCANS_READ = "scans:read"
    SCANS_UPDATE = "scans:update"
    SCANS_DELETE = "scans:delete"
    SCANS_PAUSE = "scans:pause"
    SCANS_RESUME = "scans:resume"
    
    # Findings
    FINDINGS_READ = "findings:read"
    FINDINGS_UPDATE = "findings:update"
    FINDINGS_DELETE = "findings:delete"
    FINDINGS_EXPORT = "findings:export"
    
    # Reports
    REPORTS_READ = "reports:read"
    REPORTS_GENERATE = "reports:generate"
    REPORTS_EXPORT = "reports:export"
    
    # Users
    USERS_READ = "users:read"
    USERS_CREATE = "users:create"
    USERS_UPDATE = "users:update"
    USERS_DELETE = "users:delete"
    
    # Settings
    SETTINGS_READ = "settings:read"
    SETTINGS_UPDATE = "settings:update"
    
    # Audits
    AUDITS_READ = "audits:read"

    # Platform audit (Phase 0 architecture/intelligence module)
    PLATFORM_AUDIT_READ = "platform_audit:read"
    PLATFORM_AUDIT_RUN = "platform_audit:run"
    PLATFORM_AUDIT_MANAGE = "platform_audit:manage"

    # Unified Intelligence Core (Phase 1)
    INTELLIGENCE_READ = "intelligence:read"
    INTELLIGENCE_INGEST = "intelligence:ingest"
    INTELLIGENCE_TRIAGE = "intelligence:triage"
    IDENTITY_READ = "identity:read"
    IDENTITY_COLLECT = "identity:collect"
    IDENTITY_ANALYZE = "identity:analyze"
    REASONING_READ = "reasoning:read"
    REASONING_ANALYZE = "reasoning:analyze"
    REASONING_REVIEW = "reasoning:review"        # approve/reject technique rules (admin only)

    # Malware Blast-Radius Correlation -- correlates a binary-analysis result's extracted
    # malware behaviors with the Phase-3 reasoning engine against a target asset. Granted to the
    # same roles as REASONING_READ/REASONING_ANALYZE, same precedent (it reuses that engine).
    BLAST_RADIUS_READ = "blast_radius:read"
    BLAST_RADIUS_ANALYZE = "blast_radius:analyze"

    # Scan pipelines (node graphs over the existing scanners). Running one also needs the
    # permission of every scanner node in it.
    PIPELINE_READ = "pipelines:read"
    PIPELINE_MANAGE = "pipelines:manage"
    PIPELINE_RUN = "pipelines:run"

    # Phase 7 Stage 1: Digital Twin registry/orchestration over the existing graph/snapshot
    # machinery. Granted to the same roles as REASONING_READ/REASONING_ANALYZE, same precedent
    # (it reuses that engine and does not add a new tier scheme).
    DIGITAL_TWIN_READ = "digital_twin:read"
    DIGITAL_TWIN_MANAGE = "digital_twin:manage"

    # Phase 4: campaign governance, immutable evidence / chain of custody, identity policy, agent administration. These are PLATFORM permissions; campaign-level
    # roles (lead/operator/approver/observer) are enforced on top of them inside siorf.campaigns.governance.
    CAMPAIGN_READ = "campaign:read"
    CAMPAIGN_MANAGE = "campaign:manage"          # create campaigns / change scope, ROE, members (needs campaign role 'lead' too)
    CAMPAIGN_APPROVE = "campaign:approve"        # call the vote endpoint (needs campaign role 'approver' too, never the requester)
    CAMPAIGN_SUSPEND = "campaign:suspend"        # emergency suspension of ANY campaign in the workspace
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_WRITE = "evidence:write"
    EVIDENCE_EXPORT = "evidence:export"
    EVIDENCE_ADMIN = "evidence:admin"            # retention, legal holds, deletion requests, integrity jobs (admin only)
    PURPLE_READ = "purple:read"                  # Phase 6: ATT&CK intelligence, detection content, coverage, gaps
    PURPLE_WRITE = "purple:write"                # Phase 6: mappings, threat profiles, rules, validations (still needs campaign roles to execute)
    PURPLE_ADMIN = "purple:admin"                # Phase 6: connectors, dataset sync, approvals of deployment (admin only)
    AGENTS_READ = "agents:read"
    AGENTS_ADMIN = "agents:admin"                # revoke / deactivate, trust anchors, certificate registration (admin only)
    AGENTS_OPERATE = "agents:operate"            # Phase 4B: register controllers/endpoints, request enrollments, rotate certificates, start/maintenance/health checks (still needs a campaign role)
    VALIDATION_READ = "validation:read"          # Phase 4C: read modules, plans, results
    VALIDATION_MANAGE = "validation:manage"      # register modules, build/submit plans, run approved plans (campaign roles still apply)
    VALIDATION_REVIEW = "validation:review"      # review/approve/revoke modules, trusted publishers, decide plans (admin only; segregation of duties inside)
    IDP_ADMIN = "idp:admin"                     # identity policy, group mapping, session revocation (admin only)

    # Files
    FILES_UPLOAD = "files:upload"
    FILES_READ = "files:read"
    FILES_UPDATE = "files:update"
    FILES_DELETE = "files:delete"
    
    # System
    SYSTEM_ADMIN = "system:admin"
    SYSTEM_AUTONOMOUS_TOGGLE = "system:autonomous:toggle"

    # Exploit-DB
    EXPLOITDB_READ = "exploitdb:read"
    EXPLOITDB_SYNC = "exploitdb:sync"

    # CVE/NVD/OSV-derived template library
    CVE_TEMPLATES_READ = "cve_templates:read"
    CVE_TEMPLATES_SYNC = "cve_templates:sync"

    # Authorized targets (engagement scope allow-list)
    AUTHORIZED_TARGETS_READ = "authorized_targets:read"
    AUTHORIZED_TARGETS_MANAGE = "authorized_targets:manage"

    # PoC execution — deliberately not granted below ADMIN. Running real
    # exploit code is the most dangerous action in this system.
    POC_EXECUTE = "poc:execute"

    # GenAI auto-remediation PR creation — deliberately not granted below
    # ADMIN, same reasoning as POC_EXECUTE: this writes a branch and opens
    # a pull request against the operator's real GitHub repository using a
    # caller-supplied token. Read-only listing of past attempts is not
    # separately gated - AUTO_REMEDIATION_CREATE covers both, since there's
    # no sensitive data in an attempt record beyond what's already visible
    # in the PR itself.
    AUTO_REMEDIATION_CREATE = "auto_remediation:create"

    # Recon (subdomain/IP/port/API-endpoint/directory discovery) — every scan
    # is gated on authorized_targets, so this sits alongside SCANS_* rather
    # than requiring ADMIN like POC_EXECUTE.
    RECON_CREATE = "recon:create"
    RECON_READ = "recon:read"
    RECON_DELETE = "recon:delete"

    # Network Discovery (CIDR/IP-range host discovery + port/service scan) -
    # gated on authorized_targets (IP/CIDR-aware) same as RECON_*, plus a
    # separate hard kill switch (NETWORK_SCAN_EXECUTION_ENABLED, default off)
    # in siorf/config.py because it sweeps a whole address range rather than
    # one named domain.
    NETWORK_DISCOVERY_CREATE = "network_discovery:create"
    NETWORK_DISCOVERY_READ = "network_discovery:read"
    NETWORK_DISCOVERY_DELETE = "network_discovery:delete"

    # ASM (Attack Surface Management) - authorized recon-backed asset
    # inventory, exposure diffing, and alert triage.
    ASM_CREATE = "asm:create"
    ASM_READ = "asm:read"
    ASM_MANAGE = "asm:manage"

    # SCA (dependency manifest CVE scanning) — upload-based like code_audit,
    # no live-target network I/O, so it sits alongside SCANS_* rather than
    # requiring ADMIN.
    SCA_CREATE = "sca:create"
    SCA_READ = "sca:read"
    SCA_DELETE = "sca:delete"

    # Container/IaC scanning (Dockerfile lint / image CVE / K8s manifest
    # misconfig) — upload-based like SCA/code_audit, no live-target network
    # I/O beyond OSV.dev queries, so it sits alongside SCANS_* rather than
    # requiring ADMIN.
    CONTAINER_CREATE = "container:create"
    CONTAINER_READ = "container:read"
    CONTAINER_DELETE = "container:delete"

    # SAST (static vulnerability-pattern scanning) — upload-based like
    # code_audit/SCA, no live-target network I/O, so it sits alongside
    # SCANS_* rather than requiring ADMIN.
    SAST_CREATE = "sast:create"
    SAST_READ = "sast:read"
    SAST_DELETE = "sast:delete"

    # Secrets scanning (working tree + git history) — upload-based like
    # SAST/SCA, no live-target network I/O, so it sits alongside SCANS_*
    # rather than requiring ADMIN.
    SECRETS_CREATE = "secrets:create"
    SECRETS_READ = "secrets:read"
    SECRETS_DELETE = "secrets:delete"

    # CSPM (Terraform/CloudFormation/Helm misconfig scanning) — upload-based
    # like SAST/secrets, no live-target network I/O, so it sits alongside
    # SCANS_* rather than requiring ADMIN.
    CSPM_CREATE = "cspm:create"
    CSPM_READ = "cspm:read"
    CSPM_DELETE = "cspm:delete"

    # Mobile (Android APK / iOS IPA static analysis) — upload-based like
    # SAST/secrets/CSPM, no live-target network I/O, so it sits alongside
    # SCANS_* rather than requiring ADMIN.
    MOBILE_CREATE = "mobile:create"
    MOBILE_READ = "mobile:read"
    MOBILE_DELETE = "mobile:delete"
    # Acting on a connected device from the server (Frida device listing and
    # attach, adb intents and deep links) - deliberately not granted below
    # ADMIN, same reasoning as POC_EXECUTE.
    MOBILE_DEVICE_TEST = "mobile:device_test"

    # Scan diff (diff-aware regression scanning) — read-only comparison of
    # two already-stored scans (SAST/SCA/secrets), no live-target network
    # I/O and no new data of its own beyond what SCANS_READ already covers,
    # so it sits alongside SCANS_*/SAST_* rather than requiring ADMIN.
    SCAN_DIFF_CREATE = "scan_diff:create"
    SCAN_DIFF_READ = "scan_diff:read"

    # Authz diff (multi-role authorization matrix replay, including
    # safe-mutation-marker-gated write-method testing) — an active,
    # target-facing testing capability distinct from the read-only scan_diff
    # comparison above, so it gets its own dedicated permission pair rather
    # than reusing SCAN_DIFF_* or RECON_*.
    AUTHZ_DIFF_CREATE = "authz_diff:create"
    AUTHZ_DIFF_READ = "authz_diff:read"

    # Code audit (code-honesty review: stubs/mocks/TODOs/fabricated verdicts/
    # hardcoded secrets/external-LLM usage) — upload-based like SAST/SCA/
    # secrets/CSPM/mobile, no live-target network I/O, so it sits alongside
    # SCANS_* rather than requiring ADMIN. Previously reused generic
    # SCANS_CREATE/READ/DELETE; split out to match every other upload-based
    # module's dedicated-permission convention.
    CODE_AUDIT_CREATE = "code_audit:create"
    CODE_AUDIT_READ = "code_audit:read"
    CODE_AUDIT_DELETE = "code_audit:delete"

    # Activity feed (who-did-what UI feed, distinct from the immutable
    # audits log gated by AUDITS_READ) — read-only, so it sits alongside
    # the other *_READ-only permissions rather than requiring ADMIN.
    ACTIVITY_READ = "activity:read"

    # Cross-Module Attack Graph — a computed, read-only correlation view
    # over already-gated data (NETWORK_DISCOVERY_*, and network-device-
    # posture/credentialed-infrastructure/active-directory-ldap scanner-
    # module runs, each already read-permission-gated at its own source).
    # No CREATE/DELETE of its own since nothing new is stored - it's a
    # derived view, not a resource.
    ATTACK_GRAPH_READ = "attack_graph:read"

    # Authenticated DAST profile/session evidence management. These profiles
    # contain selectors and secret references, so write/delete/export actions
    # are separated from generic scan creation.
    AUTH_DAST_PROFILE_CREATE = "auth_dast_profile:create"
    AUTH_DAST_PROFILE_READ = "auth_dast_profile:read"
    AUTH_DAST_PROFILE_DELETE = "auth_dast_profile:delete"
    AUTH_DAST_REPLAY_EXPORT = "auth_dast_replay:export"

    # SaaS engagement intake. This record defines scope, roles, auth methods,
    # boundaries, and rate limits that all later authenticated testing phases
    # must obey.
    SAAS_INTAKE_CREATE = "saas_intake:create"
    SAAS_INTAKE_READ = "saas_intake:read"
    SAAS_INTAKE_UPDATE = "saas_intake:update"
    SAAS_INTAKE_DELETE = "saas_intake:delete"

    # SaaS threat modeling workbench. Generated models include DFDs, STRIDE,
    # PASTA, MITRE mapping, and validation backlog derived from authorized
    # intake scope.
    SAAS_THREAT_MODEL_CREATE = "saas_threat_model:create"
    SAAS_THREAT_MODEL_READ = "saas_threat_model:read"
    SAAS_THREAT_MODEL_DELETE = "saas_threat_model:delete"

    # End-to-end SSDLC workspace: lifecycle gates, evidence, remediation and retests.
    SSDLC_READ = "ssdlc:read"
    SSDLC_WRITE = "ssdlc:write"
    # Release approval / risk exception. Admin-only (segregation of duties):
    # operators who attach evidence cannot also approve the release.
    SSDLC_APPROVE = "ssdlc:approve"

    # SaaS intake auto-discovery (URL/domain recon + codebase zip static
    # analysis) that pre-populates an intake for review. Distinct from
    # SAAS_INTAKE_* because it triggers background jobs (recon engine / zip
    # parsing) rather than plain CRUD, and results only ever land in an
    # intake through an explicit user-reviewed apply step - matches the
    # dedicated-permission-per-module convention used by RECON_*/CODE_AUDIT_*.
    SAAS_INTAKE_DISCOVERY_CREATE = "saas_intake_discovery:create"
    SAAS_INTAKE_DISCOVERY_READ = "saas_intake_discovery:read"
    SAAS_INTAKE_DISCOVERY_APPLY = "saas_intake_discovery:apply"
    SAAS_INTAKE_DISCOVERY_DELETE = "saas_intake_discovery:delete"


# Role to permissions mapping
ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.ADMIN: set(Permission),  # Admin has all permissions
    
    Role.OPERATOR: {
        Permission.SCANS_CREATE,
        Permission.SCANS_READ,
        Permission.SCANS_UPDATE,
        Permission.SCANS_PAUSE,
        Permission.SCANS_RESUME,
        Permission.FINDINGS_READ,
        Permission.FINDINGS_UPDATE,
        Permission.FINDINGS_EXPORT,
        Permission.REPORTS_READ,
        Permission.REPORTS_GENERATE,
        Permission.REPORTS_EXPORT,
        Permission.FILES_UPLOAD,
        Permission.FILES_READ,
        Permission.FILES_UPDATE,
        Permission.FILES_DELETE,
        Permission.EXPLOITDB_READ,
        Permission.CVE_TEMPLATES_READ,
        Permission.CVE_TEMPLATES_SYNC,
        Permission.AUTHORIZED_TARGETS_READ,
        Permission.RECON_CREATE,
        Permission.RECON_READ,
        Permission.RECON_DELETE,
        Permission.NETWORK_DISCOVERY_CREATE,
        Permission.NETWORK_DISCOVERY_READ,
        Permission.NETWORK_DISCOVERY_DELETE,
        Permission.ASM_CREATE,
        Permission.ASM_READ,
        Permission.ASM_MANAGE,
        Permission.SCA_CREATE,
        Permission.SCA_READ,
        Permission.SCA_DELETE,
        Permission.CONTAINER_CREATE,
        Permission.CONTAINER_READ,
        Permission.CONTAINER_DELETE,
        Permission.SAST_CREATE,
        Permission.SAST_READ,
        Permission.SAST_DELETE,
        Permission.SECRETS_CREATE,
        Permission.SECRETS_READ,
        Permission.SECRETS_DELETE,
        Permission.CSPM_CREATE,
        Permission.CSPM_READ,
        Permission.CSPM_DELETE,
        Permission.MOBILE_CREATE,
        Permission.MOBILE_READ,
        Permission.MOBILE_DELETE,
        Permission.SCAN_DIFF_CREATE,
        Permission.SCAN_DIFF_READ,
        Permission.AUTHZ_DIFF_CREATE,
        Permission.AUTHZ_DIFF_READ,
        Permission.CODE_AUDIT_CREATE,
        Permission.CODE_AUDIT_READ,
        Permission.CODE_AUDIT_DELETE,
        Permission.ACTIVITY_READ,
        Permission.ATTACK_GRAPH_READ,
        Permission.AUTH_DAST_PROFILE_CREATE,
        Permission.AUTH_DAST_PROFILE_READ,
        Permission.AUTH_DAST_PROFILE_DELETE,
        Permission.AUTH_DAST_REPLAY_EXPORT,
        Permission.SAAS_INTAKE_CREATE,
        Permission.SAAS_INTAKE_READ,
        Permission.SAAS_INTAKE_UPDATE,
        Permission.SAAS_INTAKE_DELETE,
        Permission.SAAS_THREAT_MODEL_CREATE,
        Permission.SAAS_THREAT_MODEL_READ,
        Permission.SAAS_THREAT_MODEL_DELETE,
        Permission.SSDLC_READ,
        Permission.SSDLC_WRITE,
        Permission.INTELLIGENCE_READ,
        Permission.INTELLIGENCE_INGEST,
        Permission.INTELLIGENCE_TRIAGE,
        Permission.IDENTITY_READ,
        Permission.IDENTITY_COLLECT,
        Permission.IDENTITY_ANALYZE,
        Permission.REASONING_READ,
        Permission.REASONING_ANALYZE,
        Permission.BLAST_RADIUS_READ,
        Permission.BLAST_RADIUS_ANALYZE,
        Permission.PIPELINE_READ,
        Permission.PIPELINE_MANAGE,
        Permission.PIPELINE_RUN,
        Permission.DIGITAL_TWIN_READ,
        Permission.DIGITAL_TWIN_MANAGE,
        Permission.CAMPAIGN_READ,
        Permission.CAMPAIGN_MANAGE,
        Permission.CAMPAIGN_APPROVE,
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_WRITE,
        Permission.EVIDENCE_EXPORT,
        Permission.VALIDATION_READ,
        Permission.VALIDATION_MANAGE,
        Permission.AGENTS_OPERATE,
        Permission.AGENTS_READ,
        Permission.PURPLE_READ,
        Permission.PURPLE_WRITE,
        Permission.SAAS_INTAKE_DISCOVERY_CREATE,
        Permission.SAAS_INTAKE_DISCOVERY_READ,
        Permission.SAAS_INTAKE_DISCOVERY_APPLY,
        Permission.SAAS_INTAKE_DISCOVERY_DELETE,
    },

    Role.AUDITOR: {
        Permission.SCANS_READ,
        Permission.FINDINGS_READ,
        Permission.REPORTS_READ,
        Permission.REPORTS_EXPORT,
        Permission.AUDITS_READ,
        Permission.PLATFORM_AUDIT_READ,
        Permission.INTELLIGENCE_READ,
        Permission.IDENTITY_READ,
        Permission.REASONING_READ,
        Permission.BLAST_RADIUS_READ,
        Permission.PIPELINE_READ,
        Permission.DIGITAL_TWIN_READ,
        Permission.CAMPAIGN_READ,
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_EXPORT,
        Permission.VALIDATION_READ,
        Permission.AGENTS_READ,
        Permission.PURPLE_READ,
        Permission.FILES_READ,
        Permission.EXPLOITDB_READ,
        Permission.CVE_TEMPLATES_READ,
        Permission.RECON_READ,
        Permission.NETWORK_DISCOVERY_READ,
        Permission.ASM_READ,
        Permission.SCA_READ,
        Permission.CONTAINER_READ,
        Permission.SAST_READ,
        Permission.SECRETS_READ,
        Permission.CSPM_READ,
        Permission.MOBILE_READ,
        Permission.SCAN_DIFF_READ,
        Permission.AUTHZ_DIFF_READ,
        Permission.CODE_AUDIT_READ,
        Permission.ACTIVITY_READ,
        Permission.ATTACK_GRAPH_READ,
        Permission.AUTH_DAST_PROFILE_READ,
        Permission.AUTH_DAST_REPLAY_EXPORT,
        Permission.SAAS_INTAKE_READ,
        Permission.SAAS_THREAT_MODEL_READ,
        Permission.SSDLC_READ,
        Permission.SAAS_INTAKE_DISCOVERY_READ,
    },

    Role.VIEWER: {
        Permission.PIPELINE_READ,
        Permission.CAMPAIGN_READ,
        Permission.FINDINGS_READ,
        Permission.REPORTS_READ,
        Permission.REPORTS_EXPORT,
        Permission.EXPLOITDB_READ,
        Permission.RECON_READ,
        Permission.NETWORK_DISCOVERY_READ,
        Permission.ASM_READ,
        Permission.SCA_READ,
        Permission.CONTAINER_READ,
        Permission.SAST_READ,
        Permission.SECRETS_READ,
        Permission.CSPM_READ,
        Permission.MOBILE_READ,
        Permission.SCAN_DIFF_READ,
        Permission.AUTHZ_DIFF_READ,
        Permission.CODE_AUDIT_READ,
        Permission.ACTIVITY_READ,
        Permission.ATTACK_GRAPH_READ,
        Permission.AUTH_DAST_PROFILE_READ,
        Permission.AUTH_DAST_REPLAY_EXPORT,
        Permission.SAAS_INTAKE_READ,
        Permission.SAAS_THREAT_MODEL_READ,
        Permission.SSDLC_READ,
        Permission.SAAS_INTAKE_DISCOVERY_READ,
    },

    # Security governance role. A CISO owns the Authorized Targets scope:
    # they alone (besides ADMIN) may create/approve/revoke target records, and
    # they get audit/governance read oversight - but NOT operator powers
    # (they cannot create scans, run PoCs, or drive exploitation). This is the
    # "normal users must not authorize targets" boundary made explicit: target
    # management is restricted to ADMIN and CISO only.
    Role.CISO: {
        Permission.AUTHORIZED_TARGETS_READ,
        Permission.AUTHORIZED_TARGETS_MANAGE,
        Permission.AUDITS_READ,
        Permission.PLATFORM_AUDIT_READ,
        Permission.ACTIVITY_READ,
        Permission.FINDINGS_READ,
        Permission.REPORTS_READ,
        Permission.REPORTS_EXPORT,
        Permission.CAMPAIGN_READ,
        Permission.EVIDENCE_READ,
        Permission.INTELLIGENCE_READ,
        Permission.RECON_READ,
        Permission.NETWORK_DISCOVERY_READ,
        Permission.ASM_READ,
    },
}


def get_permissions_for_role(role: str) -> Set[Permission]:
    """
    Get permissions for a role.
    
    Args:
        role: Role name
        
    Returns:
        Set of permissions for the role
    """
    try:
        role_enum = Role(role)
        return ROLE_PERMISSIONS.get(role_enum, set())
    except ValueError:
        return set()


def check_permission(user_permissions: List[str], required_permission: Permission) -> bool:
    """
    Check if user has required permission.
    
    Args:
        user_permissions: List of user permissions
        required_permission: Required permission
        
    Returns:
        True if user has permission
    """
    # Defensive casting to cover all Enum-to-String matching edge cases
    perms_str = [str(p) if not isinstance(p, str) else p for p in user_permissions]
    
    # Admin bypass
    if "system:admin" in perms_str or Permission.SYSTEM_ADMIN.value in perms_str:
        return True
    
    return required_permission.value in perms_str


def check_role(user_role: str, required_role: Role) -> bool:
    """
    Check if user has required role.
    
    Args:
        user_role: User role
        required_role: Required role
        
    Returns:
        True if user has role or higher
    """
    role_hierarchy = {
        Role.VIEWER: 1,
        Role.AUDITOR: 2,
        # CISO is an oversight/governance peer of AUDITOR for role-level
        # (require_role) checks - it is deliberately NOT above OPERATOR, so a
        # CISO cannot pass operator-or-admin role gates. Its distinct power
        # (authorized-target management) is granted by permission, not by this
        # linear hierarchy.
        Role.CISO: 2,
        Role.OPERATOR: 3,
        Role.ADMIN: 4,
    }

    # Mirror get_permissions_for_role's guard above: a role string outside
    # the Role enum (malformed/legacy data, a JWT claim from before a role
    # was renamed, a manually-edited DB row) must fail closed to "no role
    # matched" (level 0) rather than raise ValueError uncaught. Previously
    # this crashed with a raw 500 instead of the clean 403 require_role's
    # caller expects for a denied check.
    try:
        user_role_enum = Role(user_role)
    except ValueError:
        user_role_enum = None

    user_level = role_hierarchy.get(user_role_enum, 0)
    required_level = role_hierarchy.get(required_role, 0)
    
    return user_level >= required_level


# NOTE: require_permission/require_role/get_current_user_dependency used to
# live here as a second, unused implementation shadowed everywhere by the
# real versions in siorf/api/auth/dependencies.py (every router imports
# from there, confirmed via grep — this module was never actually wired
# into FastAPI's dependency injection). get_current_user_dependency() here
# was a stub that always returned None, so if anything had ever imported
# require_permission/require_role from THIS module instead of
# dependencies.py, every permission/role check would silently fail with a
# 403 (or worse, an AttributeError on None.get(...)) regardless of the
# caller's actual permissions. Removed rather than fixed, since
# dependencies.py already provides the real, tested implementation.
