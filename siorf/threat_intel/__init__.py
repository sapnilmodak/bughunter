"""Curated threat-intelligence helpers shared by SaaS threat modeling."""

from .attack_sync import AttackSyncManager
from .capability_extractor import extract_capability_tags, extract_context_tags
from .cve_correlation import correlate_tech_stack_cves, has_high_severity_match
from .mitre_catalog import TechniqueCatalog, get_technique_catalog
from .risk_model import RiskCalibration, estimate_annualized_loss_exposure
from .semantic_match import SemanticMatcher, get_semantic_matcher

__all__ = [
    "AttackSyncManager",
    "RiskCalibration",
    "SemanticMatcher",
    "TechniqueCatalog",
    "correlate_tech_stack_cves",
    "estimate_annualized_loss_exposure",
    "extract_capability_tags",
    "extract_context_tags",
    "get_semantic_matcher",
    "get_technique_catalog",
    "has_high_severity_match",
]
