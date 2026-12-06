"""
Attack Engine Module

Generates payloads, classifies contexts, mutates payloads, and executes attacks.
"""

from .payload_generator import PayloadGenerator
from .ai_payload_generator import AIPayloadGenerator
from .ai_business_logic_chain import AIBusinessLogicChainPlanner
from .context_classifier import ContextClassifier
from .mutator import Mutator
from .xss_engine import XSSEngine
from .sqli_engine import SQLIEngine
from .nosqli_engine import NoSQLiEngine
from .ssti_engine import SSTIEngine
from .fuzzer import Fuzzer
from .chain_builder import ChainBuilder
from .stateful_flow import StatefulFlow
from .timing_attacker import TimingAttacker
from .csrf_engine import CSRFEngine
from .clickjacking_engine import ClickjackingEngine
from .content_spoofing_engine import ContentSpoofingEngine
from .ddos_bypass_engine import DDoSProtectionBypassEngine
from .app_dos_engine import AppLayerDoSEngine
from .security_misconfig_engine import SecurityMisconfigEngine
from .component_version_engine import ComponentVersionEngine
from .graphql_engine import GraphQLEngine
from .websocket_engine import WebSocketEngine
from .ssl_tls_engine import SSLTLSEngine
from .proof_schema import (
    AttackProofBuilder,
    attach_attack_proof,
    normalize_attack_proof,
    normalize_finding,
)
from .oob_collaborator import AirgappedCollaborator
from .api_attack_matrix import APIAttackMatrix
from .authenticated_orchestrator import AuthenticatedAttackOrchestrator
from .exploitdb_guided_tester import ExploitDBGuidedTester
from .auth_attack_engine import AuthAttackEngine
from .business_logic_engine import BusinessLogicEngine
from siorf.binary_analysis import BinaryAnalysisEngine

__all__ = [
    "PayloadGenerator",
    "AIPayloadGenerator",
    "AIBusinessLogicChainPlanner",
    "ContextClassifier",
    "Mutator",
    "XSSEngine",
    "SQLIEngine",
    "NoSQLiEngine",
    "SSTIEngine",
    "Fuzzer",
    "ChainBuilder",
    "StatefulFlow",
    "TimingAttacker",
    "CSRFEngine",
    "ClickjackingEngine",
    "ContentSpoofingEngine",
    "DDoSProtectionBypassEngine",
    "AppLayerDoSEngine",
    "SecurityMisconfigEngine",
    "ComponentVersionEngine",
    "GraphQLEngine",
    "WebSocketEngine",
    "SSLTLSEngine",
    "AttackProofBuilder",
    "normalize_finding",
    "normalize_attack_proof",
    "attach_attack_proof",
    "AirgappedCollaborator",
    "APIAttackMatrix",
    "AuthenticatedAttackOrchestrator",
    "ExploitDBGuidedTester",
    "AuthAttackEngine",
    "BusinessLogicEngine",
    "BinaryAnalysisEngine",
]

