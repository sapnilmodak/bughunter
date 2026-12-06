"""FAIR-inspired quantitative risk estimate (Loss Event Frequency x Loss
Magnitude -> Annualized Loss Expectancy), layered alongside the existing
1-25 ordinal likelihood x impact score in saas_threat_model_service.py.

Honesty note: the constants in `DEFAULT_CALIBRATION` below are illustrative
industry-average reference points of the kind commonly published in breach-
cost reports (e.g. IBM Cost of a Data Breach Report, Verizon DBIR) - they
are NOT derived from this deployment's or this organization's own incident
history, because no such proprietary dataset is available here. They exist
to make the risk model's assumptions explicit and overridable rather than
implicit, not to claim precision this tool cannot actually back up. Pass a
custom `RiskCalibration` once real actuarial/insurance figures for the
organization are available.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class RiskCalibration:
    currency: str = "USD"
    # Illustrative cost-per-record by declared data classification tier.
    # Order-of-magnitude reference points only - see module docstring.
    cost_per_record: Dict[str, float] = field(
        default_factory=lambda: {
            "public": 1.0,
            "internal": 45.0,
            "confidential": 165.0,
            "pii": 165.0,
            "restricted": 180.0,
            "regulated": 180.0,
            "highly_sensitive": 210.0,
        }
    )
    # Illustrative baseline annual likelihood (0-1) that *some* exploit
    # attempt targeting this STRIDE category succeeds against a typical,
    # unmitigated instance of the exposure over a year.
    base_annual_likelihood: Dict[str, float] = field(
        default_factory=lambda: {
            "Spoofing": 0.18,
            "Tampering": 0.12,
            "Repudiation": 0.05,
            "Information Disclosure": 0.22,
            "Denial of Service": 0.10,
            "Elevation of Privilege": 0.15,
        }
    )
    mfa_multiplier: float = 0.45
    external_exposure_multiplier: float = 1.6
    multi_tenant_multiplier: float = 1.3
    manual_gate_multiplier: float = 0.75
    known_cve_multiplier: float = 1.5
    default_records_at_risk: int = 5000


DEFAULT_CALIBRATION = RiskCalibration()


def estimate_annualized_loss_exposure(
    *,
    stride_category: str,
    data_classification: str,
    externally_reachable: bool,
    mfa_enforced: bool,
    multi_tenant: bool,
    manual_approval_gate: bool,
    has_corroborating_cve: bool,
    records_at_risk: Optional[int] = None,
    calibration: RiskCalibration = DEFAULT_CALIBRATION,
) -> Dict[str, Any]:
    """Returns {annual_likelihood, single_loss_expectancy,
    annualized_loss_expectancy, currency, calibration_note}."""
    likelihood = calibration.base_annual_likelihood.get(stride_category, 0.10)
    if externally_reachable:
        likelihood *= calibration.external_exposure_multiplier
    if mfa_enforced and stride_category in {"Spoofing", "Elevation of Privilege"}:
        likelihood *= calibration.mfa_multiplier
    if multi_tenant:
        likelihood *= calibration.multi_tenant_multiplier
    if manual_approval_gate:
        likelihood *= calibration.manual_gate_multiplier
    if has_corroborating_cve:
        likelihood *= calibration.known_cve_multiplier
    likelihood = max(0.01, min(0.95, likelihood))

    cost_per_record = calibration.cost_per_record.get((data_classification or "").lower(), calibration.cost_per_record["internal"])
    records = records_at_risk if records_at_risk and records_at_risk > 0 else calibration.default_records_at_risk
    single_loss_expectancy = round(cost_per_record * records, 2)
    annualized_loss_expectancy = round(single_loss_expectancy * likelihood, 2)

    return {
        "currency": calibration.currency,
        "annual_likelihood": round(likelihood, 3),
        "records_at_risk": records,
        "single_loss_expectancy": single_loss_expectancy,
        "annualized_loss_expectancy": annualized_loss_expectancy,
        "calibration_note": (
            "Illustrative industry-average reference constants (breach-cost-report order of magnitude), "
            "not derived from this organization's own incident history. Override RiskCalibration with "
            "actual actuarial/insurance figures for a defensible number."
        ),
    }
