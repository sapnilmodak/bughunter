"""
Evidence Mapper - Evidence organization and mapping

Maps findings to evidence (requests, responses, PoCs, screenshots).
Zero hardcoded mapping - all algorithmic.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.core.models import Finding


@dataclass
class Evidence:
    """Represents evidence for a finding"""
    finding_id: str
    requests: List[Dict[str, Any]]
    responses: List[Dict[str, Any]]
    pocs: List[Dict[str, Any]]
    screenshots: List[str]
    metadata: Dict[str, Any]


class EvidenceMapper:
    """
    Evidence mapper for SIORF.
    
    Maps findings to evidence and organizes evidence.
    Zero hardcoded mapping - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize evidence mapper.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Evidence storage
        self.evidence_map: Dict[str, Evidence] = {}
    
    def map_evidence(
        self,
        finding: Finding,
        requests: List[Dict[str, Any]],
        responses: List[Dict[str, Any]],
        pocs: List[Dict[str, Any]]
    ) -> Evidence:
        """
        Map evidence to finding.
        
        Args:
            finding: Finding instance
            requests: List of request dictionaries
            responses: List of response dictionaries
            pocs: List of PoC dictionaries
            
        Returns:
            Evidence instance
        """
        finding_id = finding.id if hasattr(finding, 'id') else str(id(finding))
        
        evidence = Evidence(
            finding_id=finding_id,
            requests=requests,
            responses=responses,
            pocs=pocs,
            screenshots=[],
            metadata={
                "vuln_type": finding.vuln_type,
                "endpoint": finding.endpoint,
                "parameter": finding.parameter
            }
        )
        
        # Store evidence
        self.evidence_map[finding_id] = evidence
        
        return evidence
    
    def link_screenshot(
        self,
        finding: Finding,
        screenshot_path: str
    ) -> None:
        """
        Link screenshot to finding.
        
        Args:
            finding: Finding instance
            screenshot_path: Path to screenshot file
        """
        finding_id = finding.id if hasattr(finding, 'id') else str(id(finding))
        
        if finding_id not in self.evidence_map:
            # Create evidence if not exists
            self.evidence_map[finding_id] = Evidence(
                finding_id=finding_id,
                requests=[],
                responses=[],
                pocs=[],
                screenshots=[],
                metadata={}
            )
        
        self.evidence_map[finding_id].screenshots.append(screenshot_path)
    
    def organize_evidence(
        self,
        findings: List[Finding]
    ) -> Dict[str, Evidence]:
        """
        Organize evidence by finding.
        
        Args:
            findings: List of Finding instances
            
        Returns:
            Dictionary mapping finding IDs to Evidence
        """
        organized = {}
        
        for finding in findings:
            finding_id = finding.id if hasattr(finding, 'id') else str(id(finding))
            
            if finding_id in self.evidence_map:
                organized[finding_id] = self.evidence_map[finding_id]
            else:
                # Create empty evidence
                organized[finding_id] = Evidence(
                    finding_id=finding_id,
                    requests=[],
                    responses=[],
                    pocs=[],
                    screenshots=[],
                    metadata={}
                )
        
        return organized
    
    def generate_evidence_index(
        self,
        evidence_map: Dict[str, Evidence]
    ) -> Dict[str, Any]:
        """
        Generate evidence index.
        
        Args:
            evidence_map: Evidence map dictionary
            
        Returns:
            Evidence index dictionary
        """
        index = {
            "total_findings": len(evidence_map),
            "findings_with_evidence": sum(1 for e in evidence_map.values() if e.requests or e.responses),
            "findings_with_pocs": sum(1 for e in evidence_map.values() if e.pocs),
            "findings_with_screenshots": sum(1 for e in evidence_map.values() if e.screenshots),
            "evidence_by_finding": {}
        }
        
        for finding_id, evidence in evidence_map.items():
            index["evidence_by_finding"][finding_id] = {
                "requests_count": len(evidence.requests),
                "responses_count": len(evidence.responses),
                "pocs_count": len(evidence.pocs),
                "screenshots_count": len(evidence.screenshots)
            }
        
        return index
    
    def get_evidence(self, finding_id: str) -> Optional[Evidence]:
        """
        Get evidence for finding.
        
        Args:
            finding_id: Finding ID
            
        Returns:
            Evidence instance or None
        """
        return self.evidence_map.get(finding_id)

