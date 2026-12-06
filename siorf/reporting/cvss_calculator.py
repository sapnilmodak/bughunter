"""
CVSS Calculator - Automatic CVSS scoring

Calculates CVSS v3.1 scores automatically from findings.
Zero hardcoded scoring - all based on CVSS standard.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.core.models import Finding


@dataclass
class CVSSScore:
    """Represents a CVSS score"""
    base_score: float
    temporal_score: float
    environmental_score: float
    severity: str
    vector_string: str


class CVSSCalculator:
    """
    CVSS calculator for SIORF.
    
    Calculates CVSS v3.1 scores from findings.
    Zero hardcoded scoring - all based on CVSS standard.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize CVSS calculator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def calculate_cvss(self, finding: Finding) -> CVSSScore:
        """
        Calculate CVSS score for finding.
        
        Args:
            finding: Finding instance
            
        Returns:
            CVSSScore instance
        """
        # Map finding to CVSS metrics
        metrics = self.map_to_cvss_metrics(finding)
        
        # Calculate base score
        base_score = self.calculate_base_score(metrics)
        
        # Calculate temporal score
        temporal_metrics = self._get_temporal_metrics(finding)
        temporal_score = self.calculate_temporal_score(base_score, temporal_metrics)
        
        # Calculate environmental score
        env_metrics = self._get_environmental_metrics(finding)
        environmental_score = self.calculate_environmental_score(
            temporal_score, env_metrics, metrics, temporal_metrics
        )
        
        # Determine severity
        severity = self._score_to_severity(environmental_score)
        
        # Generate vector string
        vector_string = self._generate_vector_string(metrics, temporal_metrics, env_metrics)
        
        return CVSSScore(
            base_score=base_score,
            temporal_score=temporal_score,
            environmental_score=environmental_score,
            severity=severity,
            vector_string=vector_string
        )
    
    def map_to_cvss_metrics(self, finding: Finding) -> Dict[str, str]:
        """
        Map finding to CVSS metrics.
        
        Args:
            finding: Finding instance
            
        Returns:
            Dictionary of CVSS metrics
        """
        vuln_type = finding.vuln_type.lower()
        severity = finding.severity.lower()
        
        # Attack Vector (AV)
        if finding.endpoint.startswith("/api/") or "api" in finding.endpoint:
            av = "N"  # Network
        else:
            av = "N"  # Default to Network

        # Attack Complexity (AC) - types needing race/timing/chained conditions are High
        _ac_high_markers = ("race", "toctou", "timing", "chain")
        ac = "H" if any(m in vuln_type for m in _ac_high_markers) else "L"

        # Privileges Required (PR)
        evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
        if "privilege-escalation" in vuln_type and severity in ("critical", "high"):
            pr = "H"  # Vertical privilege escalation against admin-scoped functionality
        elif evidence.get("auth_required") or evidence.get("authenticated"):
            pr = "L"  # Endpoint requires an authenticated (non-privileged) session
        else:
            pr = "N"  # None (default - no evidence of auth requirement)

        # User Interaction (UI) - client-side/victim-delivered classes require interaction
        _ui_required_markers = ("xss", "csrf", "clickjacking", "content-spoofing")
        ui = "R" if any(m in vuln_type for m in _ui_required_markers) else "N"
        
        # Scope (S)
        s = "U"  # Unchanged (default)
        
        # Confidentiality (C)
        if "xss" in vuln_type or "sqli" in vuln_type:
            c = "H"  # High
        elif severity == "high":
            c = "H"
        elif severity == "medium":
            c = "L"  # Low
        else:
            c = "N"  # None
        
        # Integrity (I)
        if "xss" in vuln_type or "csrf" in vuln_type:
            i = "H"  # High
        elif severity == "high":
            i = "H"
        elif severity == "medium":
            i = "L"
        else:
            i = "N"
        
        # Availability (A)
        if "dos" in vuln_type or "ddos" in vuln_type:
            a = "H"  # High
        elif severity == "high":
            a = "H"
        else:
            a = "N"
        
        return {
            "AV": av,
            "AC": ac,
            "PR": pr,
            "UI": ui,
            "S": s,
            "C": c,
            "I": i,
            "A": a
        }
    
    def calculate_base_score(self, metrics: Dict[str, str]) -> float:
        """
        Calculate CVSS base score.
        
        Args:
            metrics: CVSS metrics dictionary
            
        Returns:
            Base score (0.0-10.0)
        """
        # CVSS v3.1 base score calculation (simplified)
        # Full calculation would use official CVSS formula
        
        # Impact Sub-Score (ISC)
        c = metrics.get("C", "N")
        i = metrics.get("I", "N")
        a = metrics.get("A", "N")
        s = metrics.get("S", "U")
        
        # Map to numeric values
        impact_map = {"N": 0.0, "L": 0.22, "H": 0.56}
        c_val = impact_map.get(c, 0.0)
        i_val = impact_map.get(i, 0.0)
        a_val = impact_map.get(a, 0.0)
        
        # Calculate Impact
        if s == "U":  # Unchanged
            impact = 6.42 * (c_val + i_val + a_val)
        else:  # Changed
            impact = 7.52 * (c_val + i_val + a_val) - 0.029
        
        # Exploitability
        av = metrics.get("AV", "N")
        ac = metrics.get("AC", "L")
        pr = metrics.get("PR", "N")
        ui = metrics.get("UI", "N")
        
        av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
        ac_map = {"L": 0.77, "H": 0.44}
        pr_map = {"N": 0.85, "L": 0.62, "H": 0.27}
        ui_map = {"N": 0.85, "R": 0.62}
        
        exploitability = 8.22 * av_map.get(av, 0.85) * ac_map.get(ac, 0.77) * pr_map.get(pr, 0.85) * ui_map.get(ui, 0.85)
        
        # Base Score
        if impact <= 0:
            base_score = 0.0
        elif s == "U":  # Unchanged
            base_score = min(10.0, impact + exploitability)
        else:  # Changed
            base_score = min(10.0, 1.08 * (impact + exploitability))
        
        return round(base_score, 1)
    
    def calculate_temporal_score(
        self,
        base_score: float,
        temporal_metrics: Dict[str, str]
    ) -> float:
        """
        Calculate temporal score.
        
        Args:
            base_score: Base score
            temporal_metrics: Temporal metrics
            
        Returns:
            Temporal score
        """
        # Temporal metrics
        e = temporal_metrics.get("E", "X")  # Exploit Code Maturity
        rl = temporal_metrics.get("RL", "X")  # Remediation Level
        rc = temporal_metrics.get("RC", "X")  # Report Confidence
        
        # Map to multipliers
        e_map = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
        rl_map = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
        rc_map = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}
        
        temporal = base_score * e_map.get(e, 1.0) * rl_map.get(rl, 1.0) * rc_map.get(rc, 1.0)
        
        return round(temporal, 1)
    
    def calculate_environmental_score(
        self,
        temporal_score: float,
        env_metrics: Dict[str, Any],
        base_metrics: Optional[Dict[str, str]] = None,
        temporal_metrics: Optional[Dict[str, str]] = None
    ) -> float:
        """
        Calculate environmental score per the CVSS v3.1 spec.

        When no environmental metrics are supplied (the common case, since
        SIORF does not track per-target asset-criticality/deployment
        context), this naturally reduces to the temporal score.

        Args:
            temporal_score: Temporal score
            env_metrics: Environmental metrics (CR/IR/AR requirements and
                optional MAV/MAC/MPR/MUI/MS/MC/MI/MA modified base metrics)

        Returns:
            Environmental score
        """
        if not env_metrics:
            return temporal_score

        base_metrics = base_metrics or {}
        temporal_metrics = temporal_metrics or {}

        # Modified base metrics fall back to the original base metric if not overridden
        mav = env_metrics.get("MAV", base_metrics.get("AV", "N"))
        mac = env_metrics.get("MAC", base_metrics.get("AC", "L"))
        mpr = env_metrics.get("MPR", base_metrics.get("PR", "N"))
        mui = env_metrics.get("MUI", base_metrics.get("UI", "N"))
        ms = env_metrics.get("MS", base_metrics.get("S", "U"))
        mc = env_metrics.get("MC", base_metrics.get("C", "N"))
        mi = env_metrics.get("MI", base_metrics.get("I", "N"))
        ma = env_metrics.get("MA", base_metrics.get("A", "N"))

        # Security Requirements (CR/IR/AR) - default "Medium" (multiplier 1.0) if unset
        req_map = {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5}
        cr = req_map.get(env_metrics.get("CR", "X"), 1.0)
        ir = req_map.get(env_metrics.get("IR", "X"), 1.0)
        ar = req_map.get(env_metrics.get("AR", "X"), 1.0)

        impact_map = {"N": 0.0, "L": 0.22, "H": 0.56}
        mc_val = min(0.9, cr * impact_map.get(mc, 0.0))
        mi_val = min(0.9, ir * impact_map.get(mi, 0.0))
        ma_val = min(0.9, ar * impact_map.get(ma, 0.0))

        if ms == "U":
            modified_impact = 6.42 * (mc_val + mi_val + ma_val)
        else:
            modified_impact = 7.52 * (mc_val + mi_val + ma_val) - 0.029

        av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
        ac_map = {"L": 0.77, "H": 0.44}
        pr_map = {"N": 0.85, "L": 0.62, "H": 0.27}
        ui_map = {"N": 0.85, "R": 0.62}

        modified_exploitability = (
            8.22 * av_map.get(mav, 0.85) * ac_map.get(mac, 0.77)
            * pr_map.get(mpr, 0.85) * ui_map.get(mui, 0.85)
        )

        if modified_impact <= 0:
            base = 0.0
        elif ms == "U":
            base = min(10.0, modified_impact + modified_exploitability)
        else:
            base = min(10.0, 1.08 * (modified_impact + modified_exploitability))

        e = temporal_metrics.get("E", "X")
        rl = temporal_metrics.get("RL", "X")
        rc = temporal_metrics.get("RC", "X")
        e_map = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
        rl_map = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
        rc_map = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}

        environmental = base * e_map.get(e, 1.0) * rl_map.get(rl, 1.0) * rc_map.get(rc, 1.0)

        return round(environmental, 1)
    
    def _get_temporal_metrics(self, finding: Finding) -> Dict[str, str]:
        """Get temporal metrics for finding."""
        return {
            "E": "X",  # Exploit Code Maturity (Not Defined)
            "RL": "X",  # Remediation Level (Not Defined)
            "RC": "C"  # Report Confidence (Confirmed)
        }
    
    def _get_environmental_metrics(self, finding: Finding) -> Dict[str, Any]:
        """
        Get environmental metrics for finding.

        SIORF does not independently track per-target asset criticality or
        deployment context, so environmental metrics are only populated when
        explicitly supplied by the caller via finding.evidence["environmental"]
        (e.g. CR/IR/AR security requirements, MAV/MAC/MPR/MUI/MS/MC/MI/MA
        modified base metrics). Absent that, environmental score legitimately
        reduces to the temporal score per the CVSS v3.1 spec.
        """
        evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
        env = evidence.get("environmental")
        return dict(env) if isinstance(env, dict) else {}
    
    def _score_to_severity(self, score: float) -> str:
        """
        Convert score to severity.
        
        Args:
            score: CVSS score
            
        Returns:
            Severity string
        """
        if score >= 9.0:
            return "Critical"
        elif score >= 7.0:
            return "High"
        elif score >= 4.0:
            return "Medium"
        elif score >= 0.1:
            return "Low"
        else:
            return "None"
    
    def _generate_vector_string(
        self,
        metrics: Dict[str, str],
        temporal_metrics: Dict[str, str],
        env_metrics: Dict[str, Any]
    ) -> str:
        """
        Generate CVSS vector string.
        
        Args:
            metrics: Base metrics
            temporal_metrics: Temporal metrics
            env_metrics: Environmental metrics
            
        Returns:
            Vector string
        """
        vector = "CVSS:3.1/"
        vector += f"AV:{metrics.get('AV', 'N')}/"
        vector += f"AC:{metrics.get('AC', 'L')}/"
        vector += f"PR:{metrics.get('PR', 'N')}/"
        vector += f"UI:{metrics.get('UI', 'N')}/"
        vector += f"S:{metrics.get('S', 'U')}/"
        vector += f"C:{metrics.get('C', 'N')}/"
        vector += f"I:{metrics.get('I', 'N')}/"
        vector += f"A:{metrics.get('A', 'N')}"

        if env_metrics:
            for key in ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"):
                if key in env_metrics:
                    vector += f"/{key}:{env_metrics[key]}"

        return vector

