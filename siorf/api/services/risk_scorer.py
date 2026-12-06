"""
Risk Scorer Service - Calculate risk scores for scans and findings

Provides weighted risk scoring based on severity, confidence, and other factors.
"""

import math
from typing import Optional, Dict, Any, List
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.storage.database_factory import create_database


def coerce_number(value: Any, default: Optional[float] = None) -> Optional[float]:
    """A finite float from stored finding data (None, text and NaN become ``default``)."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


class RiskScorer:
    """
    Service for calculating risk scores.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize risk scorer.
        
        Args:
            config: Optional configuration
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Default severity weights
        self.severity_weights = self.config.get("severity_weights", {
            "high": 10.0,
            "medium": 5.0,
            "low": 2.0,
            "info": 1.0
        })
        
        # Confidence multiplier
        self.confidence_multiplier = self.config.get("confidence_multiplier", True)
        
        # Vulnerability type weights (can be customized)
        self.vuln_type_weights = self.config.get("vuln_type_weights", {
            "sql_injection": 1.5,
            "xss": 1.3,
            "command_injection": 1.5,
            "path_traversal": 1.4,
            "ssrf": 1.6,
            "xxe": 1.5,
            "rce": 2.0,
            "authentication_bypass": 1.8,
            "authorization_bypass": 1.7,
            "csrf": 1.2,
            "idor": 1.3
        })
    
    def calculate_finding_risk_score(self, finding: Dict[str, Any]) -> float:
        """
        Calculate risk score for a single finding.
        
        Args:
            finding: Finding dictionary
            
        Returns:
            Risk score (0-100)
        """
        # Base score from severity
        severity = str(finding.get("severity") or "medium").lower()
        base_score = self.severity_weights.get(severity, 5.0)
        
        # Apply confidence multiplier
        confidence = coerce_number(finding.get("confidence"), 0.5)
        if self.confidence_multiplier:
            base_score *= confidence
        
        # Apply vulnerability type multiplier
        vuln_type = str(finding.get("vulnerability") or finding.get("type") or "").lower()
        type_multiplier = 1.0
        for vuln_key, weight in self.vuln_type_weights.items():
            if vuln_key in vuln_type:
                type_multiplier = weight
                break
        
        score = base_score * type_multiplier
        
        # Cap at 100
        return min(score, 100.0)
    
    def calculate_scan_risk_score(
        self,
        findings: List[Dict[str, Any]],
        method: str = "weighted_average"
    ) -> Dict[str, Any]:
        """
        Calculate overall risk score for a scan.
        
        Args:
            findings: List of findings
            method: Calculation method (weighted_average, max, sum)
            
        Returns:
            Risk score details
        """
        if not findings:
            return {
                "risk_score": 0.0,
                "risk_level": "low",
                "findings_count": 0,
                "severity_breakdown": {}
            }
        
        # Calculate individual scores
        finding_scores = []
        severity_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
        
        for finding in findings:
            score = self.calculate_finding_risk_score(finding)
            finding_scores.append(score)
            
            sev = str(finding.get("severity") or "medium").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        # Calculate overall score based on method
        if method == "max":
            overall_score = max(finding_scores)
        elif method == "sum":
            overall_score = sum(finding_scores)
            # Normalize to 0-100
            overall_score = min(overall_score / len(findings) * 10, 100.0)
        else:  # weighted_average
            # Weight by severity
            total_weight = 0.0
            weighted_sum = 0.0
            
            for finding, score in zip(findings, finding_scores):
                severity = str(finding.get("severity") or "medium").lower()
                weight = self.severity_weights.get(severity, 5.0)
                weighted_sum += score * weight
                total_weight += weight
            
            overall_score = weighted_sum / total_weight if total_weight > 0 else 0.0
        
        # Determine risk level
        if overall_score >= 70:
            risk_level = "critical"
        elif overall_score >= 50:
            risk_level = "high"
        elif overall_score >= 30:
            risk_level = "medium"
        elif overall_score >= 10:
            risk_level = "low"
        else:
            risk_level = "minimal"
        
        return {
            "risk_score": round(overall_score, 2),
            "risk_level": risk_level,
            "findings_count": len(findings),
            "severity_breakdown": severity_counts,
            "method": method
        }
    
    async def calculate_organization_risk_score(
        self,
        scan_ids: Optional[List[str]] = None,
        requesting_user: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Calculate overall risk score for organization (all scans or specified).

        When ``requesting_user`` is given, only scans that caller may view are scored.

        Args:
            scan_ids: Optional list of scan IDs (if None, uses all scans)
            
        Returns:
            Organization risk score
        """
        try:
            from siorf.api.services.scan_service import ScanService
            from siorf.api.dependencies import get_scan_service
            
            try:
                scan_service = get_scan_service()
            except Exception as e:
                self.logger.warning(f"Could not get scan service: {e}")
                return {"error": "Scan service not available"}
            
            if not scan_service:
                return {"error": "Scan service not available"}
            
            # Get scans
            if scan_ids:
                scans = []
                for scan_id in scan_ids:
                    scan = await scan_service.get_scan(scan_id, requesting_user=requesting_user)
                    if scan:
                        scans.append(scan)
            else:
                scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=requesting_user)
            
            # Calculate scores for each scan
            scan_scores = []
            total_findings = 0
            
            for scan in scans:
                findings = await scan_service.get_findings(
                    scan_id=scan.job_id,
                    limit=10000,
                    offset=0,
                    requesting_user=requesting_user,
                )
                
                if findings:
                    score_data = self.calculate_scan_risk_score(findings)
                    scan_scores.append({
                        "scan_id": scan.job_id,
                        "target": scan.target,
                        "risk_score": score_data["risk_score"],
                        "risk_level": score_data["risk_level"],
                        "findings_count": len(findings)
                    })
                    total_findings += len(findings)
            
            # Calculate overall organization score
            if scan_scores:
                avg_score = sum(s["risk_score"] for s in scan_scores) / len(scan_scores)
                
                # Determine overall risk level
                if avg_score >= 70:
                    org_risk_level = "critical"
                elif avg_score >= 50:
                    org_risk_level = "high"
                elif avg_score >= 30:
                    org_risk_level = "medium"
                elif avg_score >= 10:
                    org_risk_level = "low"
                else:
                    org_risk_level = "minimal"
                
                return {
                    "organization_risk_score": round(avg_score, 2),
                    "organization_risk_level": org_risk_level,
                    "total_scans": len(scans),
                    "total_findings": total_findings,
                    "scan_scores": scan_scores
                }
            else:
                return {
                    "organization_risk_score": 0.0,
                    "organization_risk_level": "minimal",
                    "total_scans": 0,
                    "total_findings": 0,
                    "scan_scores": []
                }
                
        except Exception as e:
            self.logger.error(f"Failed to calculate organization risk score: {e}", exc_info=True)
            return {"error": str(e)}
    
    def get_risk_trend(
        self,
        scan_scores: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Calculate risk trend over time.
        
        Args:
            scan_scores: List of scan score dictionaries with timestamps
            
        Returns:
            Trend analysis
        """
        if not scan_scores:
            return {
                "trend": "stable",
                "change": 0.0,
                "data_points": []
            }
        
        # Sort by timestamp
        sorted_scores = sorted(scan_scores, key=lambda x: x.get("timestamp", 0))
        
        # Calculate trend
        if len(sorted_scores) < 2:
            return {
                "trend": "stable",
                "change": 0.0,
                "data_points": sorted_scores
            }
        
        first_half = sorted_scores[:len(sorted_scores)//2]
        second_half = sorted_scores[len(sorted_scores)//2:]
        
        avg_first = sum(s.get("risk_score", 0) for s in first_half) / len(first_half)
        avg_second = sum(s.get("risk_score", 0) for s in second_half) / len(second_half)
        
        change = avg_second - avg_first
        
        if change > 5:
            trend = "increasing"
        elif change < -5:
            trend = "decreasing"
        else:
            trend = "stable"
        
        return {
            "trend": trend,
            "change": round(change, 2),
            "data_points": sorted_scores
        }


def get_risk_scorer(config: Optional[Dict[str, Any]] = None) -> RiskScorer:
    """
    Get risk scorer instance.
    
    Args:
        config: Optional configuration
        
    Returns:
        RiskScorer instance
    """
    return RiskScorer(config)

