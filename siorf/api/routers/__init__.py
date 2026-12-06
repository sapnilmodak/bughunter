"""
API Routers - FastAPI route handlers
"""

from .scans import router as scans_router
from .workbench import router as workbench_router
from .findings import router as findings_router
from .reports import router as reports_router
from .status import router as status_router
from .settings import router as settings_router
from .users import router as users_router
from .audits import router as audits_router
from .platform_audit import router as platform_audit_router
from .intelligence import router as intelligence_router
from .intelligence_governance import router as intelligence_governance_router
from .identity import router as identity_router
from .reasoning import router as reasoning_router
from .blast_radius import router as blast_radius_router
from .digital_twin import router as digital_twin_router
from .campaigns import router as campaigns_router, gateway as agent_gateway_router
from .redteam_ops import router as redteam_ops_router, gateway as redteam_gateway_router
from .agent_fleet import router as agent_fleet_router, gateway as agent_fleet_gateway_router
from .attack_reference import router as attack_reference_router, tenant as purple_intelligence_router
from .purple_ops import router as purple_ops_router, ingest as purple_ingest_router
from .validation import router as validation_router
from .metasploit import router as metasploit_router
from .evidence_intel import router as evidence_intel_router, graph_router as attack_graph_evidence_router, replay_router as campaign_replay_router
from .auth import router as auth_router
from .system import router as system_router
from .files import router as files_router
from .notifications import router as notifications_router
from .webhooks import router as webhooks_router
from .analytics import router as analytics_router
from .api_keys import router as api_keys_router
from .comments import router as comments_router
from .activity import router as activity_router
from .schedules import router as schedules_router
from .templates import router as templates_router
from .sessions import router as sessions_router
from .retention import router as retention_router
from .batch import router as batch_router
from .archive import router as archive_router
from .backup import router as backup_router
from .payloads import router as payloads_router
from .rules import router as rules_router
from .binary_analysis import router as binary_analysis_router
from .code_audit import router as code_audit_router
from .repo_review import router as repo_review_router
from .recon import router as recon_router
from .network_discovery import router as network_discovery_router
from .attack_graph import router as attack_graph_router
from .unified_engagement import router as unified_engagement_router
from .remediation import router as remediation_router
from .asm import router as asm_router
from .asm_monitoring import router as asm_monitoring_router
from .mutation_corpus import router as mutation_corpus_router
from .sca import router as sca_router
from .container import router as container_router
from .sast import router as sast_router
from .scan_diff import router as scan_diff_router
from .authz_diff import router as authz_diff_router
from .fp_tracking import router as fp_tracking_router
from .secrets import router as secrets_router
from .cspm import router as cspm_router
from .mobile import router as mobile_router
from .purple_team import router as purple_team_router
from .integrations import router as integrations_router
from .dashboard import router as dashboard_router
from .search import router as search_router
from .charts import router as charts_router
from .workspaces import router as workspaces_router
from .export import router as export_router
from .ui import router as ui_router
from .realtime import router as realtime_router
from .exploitdb import router as exploitdb_router
from .exploit_intel import router as exploit_intel_router
from .feed_intel import router as feed_intel_router
from .rulepacks import router as rulepacks_router
from .cve_templates import router as cve_templates_router
from .local_llm import router as local_llm_router
from .scanner_modules import router as scanner_modules_router
from .authenticated_dast import router as authenticated_dast_router
from .saas_intake import router as saas_intake_router
from .saas_intake_discovery import router as saas_intake_discovery_router
from .saas_threat_model import router as saas_threat_model_router
from .tenant_assignment import router as tenant_assignment_router
from .ssdlc import router as ssdlc_router
from .assistant import router as assistant_router
from .benchmarks import router as benchmarks_router
from .attack_intelligence import router as attack_intelligence_router
from .continuous_loop import router as continuous_loop_router
from .command_center import router as command_center_router
from .billing import router as billing_router
from .scan_pipelines import router as scan_pipelines_router
from .finding_imports import router as finding_imports_router
from .queue_jobs import router as queue_jobs_router

__all__ = [
    "finding_imports_router",
    "queue_jobs_router",
    "command_center_router",
    "billing_router",
    "scan_pipelines_router",
    "scans_router",
    "workbench_router",
    "findings_router",
    "reports_router",
    "status_router",
    "settings_router",
    "users_router",
    "audits_router",
    "platform_audit_router",
    "intelligence_router",
    "intelligence_governance_router",
    "identity_router",
    "reasoning_router",
    "blast_radius_router",
    "digital_twin_router",
    "campaigns_router",
    "redteam_ops_router",
    "redteam_gateway_router",
    "agent_fleet_router",
    "agent_fleet_gateway_router",
    "attack_reference_router",
    "purple_intelligence_router",
    "purple_ops_router",
    "purple_ingest_router",
    "validation_router",
    "metasploit_router",
    "evidence_intel_router",
    "attack_graph_evidence_router",
    "campaign_replay_router",
    "agent_gateway_router",
    "auth_router",
    "system_router",
    "files_router",
    "notifications_router",
    "webhooks_router",
    "analytics_router",
    "api_keys_router",
    "comments_router",
    "activity_router",
    "schedules_router",
    "templates_router",
    "sessions_router",
    "retention_router",
    "batch_router",
    "archive_router",
    "backup_router",
    "payloads_router",
    "rules_router",
    "binary_analysis_router",
    "code_audit_router",
    "repo_review_router",
    "recon_router",
    "network_discovery_router",
    "attack_graph_router",
    "unified_engagement_router",
    "remediation_router",
    "asm_router",
    "asm_monitoring_router",
    "mutation_corpus_router",
    "sca_router",
    "container_router",
    "sast_router",
    "scan_diff_router",
    "authz_diff_router",
    "fp_tracking_router",
    "secrets_router",
    "cspm_router",
    "mobile_router",
    "purple_team_router",
    "integrations_router",
    "dashboard_router",
    "search_router",
    "charts_router",
    "workspaces_router",
    "export_router",
    "ui_router",
    "realtime_router",
    "exploitdb_router",
    "exploit_intel_router",
    "feed_intel_router",
    "rulepacks_router",
    "cve_templates_router",
    "local_llm_router",
    "scanner_modules_router",
    "authenticated_dast_router",
    "saas_intake_router",
    "saas_intake_discovery_router",
    "saas_threat_model_router",
    "tenant_assignment_router",
    "ssdlc_router",
    "assistant_router",
    "benchmarks_router",
    "attack_intelligence_router",
    "continuous_loop_router",
]
