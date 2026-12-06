"""
Result Aggregator - Result aggregation and deduplication

Aggregates results from multiple targets, deduplicates findings,
and generates summary reports. Zero hardcoded aggregation - all algorithmic.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass, asdict
from collections import defaultdict

from siorf.utils.logger import Logger
from siorf.core.models import Finding


@dataclass
class AggregatedResult:
    """Represents aggregated scan results"""
    total_targets: int
    targets_scanned: int
    targets_failed: int
    total_findings: int
    unique_findings: int
    findings_by_severity: Dict[str, int]
    findings_by_type: Dict[str, int]
    findings: List[Finding]
    statistics: Dict[str, Any]


class ResultAggregator:
    """
    Result aggregator for SIORF.
    
    Aggregates results from multiple targets with deduplication.
    Zero hardcoded aggregation - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize result aggregator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def aggregate_results(
        self,
        results_list: List[Dict[str, Any]]
    ) -> AggregatedResult:
        """
        Aggregate all results.
        
        Args:
            results_list: List of result dictionaries from targets
            
        Returns:
            AggregatedResult instance
        """
        all_findings = []
        targets_scanned = 0
        targets_failed = 0
        
        # Collect all findings
        for result in results_list:
            if result.get("success", False):
                targets_scanned += 1
                findings = result.get("findings", [])
                all_findings.extend(findings)
            else:
                targets_failed += 1
        
        # Deduplicate findings
        unique_findings = self.deduplicate_findings(all_findings)
        
        # Merge similar findings
        merged_findings = self.merge_similar_findings(unique_findings)
        
        # Calculate statistics
        statistics = self.calculate_statistics(results_list, merged_findings)
        
        # Group by severity and type
        findings_by_severity = defaultdict(int)
        findings_by_type = defaultdict(int)
        
        for finding in merged_findings:
            findings_by_severity[finding.severity] += 1
            findings_by_type[finding.vuln_type] += 1
        
        return AggregatedResult(
            total_targets=len(results_list),
            targets_scanned=targets_scanned,
            targets_failed=targets_failed,
            total_findings=len(all_findings),
            unique_findings=len(merged_findings),
            findings_by_severity=dict(findings_by_severity),
            findings_by_type=dict(findings_by_type),
            findings=merged_findings,
            statistics=statistics
        )
    
    def deduplicate_findings(self, findings: List[Finding]) -> List[Finding]:
        """
        Deduplicate findings.
        
        Args:
            findings: List of Finding instances
            
        Returns:
            Deduplicated list
        """
        seen = set()
        unique = []
        
        for finding in findings:
            # Create signature for finding
            signature = self._create_finding_signature(finding)
            
            if signature not in seen:
                seen.add(signature)
                unique.append(finding)
        
        return unique
    
    def merge_similar_findings(self, findings: List[Finding]) -> List[Finding]:
        """
        Merge similar findings.
        
        Args:
            findings: List of Finding instances
            
        Returns:
            Merged list
        """
        # Group by signature
        groups = defaultdict(list)
        
        for finding in findings:
            signature = self._create_finding_signature(finding)
            groups[signature].append(finding)
        
        merged = []
        
        for group in groups.values():
            if len(group) == 1:
                merged.append(group[0])
            else:
                # Merge multiple findings
                merged_finding = self._merge_finding_group(group)
                merged.append(merged_finding)
        
        return merged
    
    def calculate_statistics(
        self,
        results_list: List[Dict[str, Any]],
        findings: List[Finding]
    ) -> Dict[str, Any]:
        """
        Calculate overall statistics.
        
        Args:
            results_list: List of result dictionaries
            findings: List of findings
            
        Returns:
            Statistics dictionary
        """
        stats = {
            "total_targets": len(results_list),
            "targets_scanned": sum(1 for r in results_list if r.get("success", False)),
            "targets_failed": sum(1 for r in results_list if not r.get("success", False)),
            "total_findings": len(findings),
            "high_severity": sum(1 for f in findings if f.severity == "high"),
            "medium_severity": sum(1 for f in findings if f.severity == "medium"),
            "low_severity": sum(1 for f in findings if f.severity == "low"),
            "avg_confidence": sum(f.confidence for f in findings) / len(findings) if findings else 0.0
        }
        
        return stats
    
    def generate_summary(
        self,
        aggregated_results: AggregatedResult
    ) -> str:
        """
        Generate summary report.
        
        Args:
            aggregated_results: AggregatedResult instance
            
        Returns:
            Summary string
        """
        summary = f"""
SIORF Scan Summary
==================

Targets: {aggregated_results.targets_scanned}/{aggregated_results.total_targets} scanned
Failed: {aggregated_results.targets_failed}

Findings: {aggregated_results.unique_findings} unique ({aggregated_results.total_findings} total)

By Severity:
  High: {aggregated_results.findings_by_severity.get('high', 0)}
  Medium: {aggregated_results.findings_by_severity.get('medium', 0)}
  Low: {aggregated_results.findings_by_severity.get('low', 0)}

By Type:
"""
        for vuln_type, count in aggregated_results.findings_by_type.items():
            summary += f"  {vuln_type}: {count}\n"
        
        return summary
    
    def _create_finding_signature(self, finding: Finding) -> str:
        """
        Create signature for finding (for deduplication).
        
        Args:
            finding: Finding instance
            
        Returns:
            Signature string
        """
        # Create signature from key attributes
        parts = [
            finding.vuln_type,
            finding.endpoint,
            finding.parameter or "",
            str(finding.severity)
        ]
        
        return "|".join(parts)
    
    def _merge_finding_group(self, group: List[Finding]) -> Finding:
        """
        Merge group of similar findings.
        
        Args:
            group: List of similar Finding instances
            
        Returns:
            Merged Finding instance
        """
        # Use first finding as base
        merged = group[0]
        
        # Update with highest confidence
        max_confidence = max(f.confidence for f in group)
        merged.confidence = max_confidence
        
        # Combine evidence
        all_evidence = []
        for f in group:
            if hasattr(f, 'evidence') and f.evidence:
                all_evidence.extend(f.evidence if isinstance(f.evidence, list) else [f.evidence])
        
        if all_evidence:
            merged.evidence = all_evidence
        
        return merged

