"""FAIR-inspired quantitative risk estimate (risk_model.py)."""

import unittest

from siorf.threat_intel.risk_model import DEFAULT_CALIBRATION, RiskCalibration, estimate_annualized_loss_exposure


class TestEstimateAnnualizedLossExposure(unittest.TestCase):
    def test_higher_classification_increases_loss_exposure(self):
        low = estimate_annualized_loss_exposure(
            stride_category="Information Disclosure", data_classification="public",
            externally_reachable=False, mfa_enforced=True, multi_tenant=False,
            manual_approval_gate=True, has_corroborating_cve=False,
        )
        high = estimate_annualized_loss_exposure(
            stride_category="Information Disclosure", data_classification="restricted",
            externally_reachable=False, mfa_enforced=True, multi_tenant=False,
            manual_approval_gate=True, has_corroborating_cve=False,
        )
        self.assertGreater(high["single_loss_expectancy"], low["single_loss_expectancy"])
        self.assertGreater(high["annualized_loss_expectancy"], low["annualized_loss_expectancy"])

    def test_mitigating_factors_reduce_likelihood(self):
        exposed = estimate_annualized_loss_exposure(
            stride_category="Spoofing", data_classification="internal",
            externally_reachable=True, mfa_enforced=False, multi_tenant=True,
            manual_approval_gate=False, has_corroborating_cve=False,
        )
        mitigated = estimate_annualized_loss_exposure(
            stride_category="Spoofing", data_classification="internal",
            externally_reachable=True, mfa_enforced=True, multi_tenant=True,
            manual_approval_gate=True, has_corroborating_cve=False,
        )
        self.assertGreater(exposed["annual_likelihood"], mitigated["annual_likelihood"])

    def test_corroborating_cve_increases_likelihood(self):
        without_cve = estimate_annualized_loss_exposure(
            stride_category="Tampering", data_classification="internal",
            externally_reachable=True, mfa_enforced=False, multi_tenant=False,
            manual_approval_gate=False, has_corroborating_cve=False,
        )
        with_cve = estimate_annualized_loss_exposure(
            stride_category="Tampering", data_classification="internal",
            externally_reachable=True, mfa_enforced=False, multi_tenant=False,
            manual_approval_gate=False, has_corroborating_cve=True,
        )
        self.assertGreater(with_cve["annual_likelihood"], without_cve["annual_likelihood"])

    def test_likelihood_stays_within_bounds(self):
        result = estimate_annualized_loss_exposure(
            stride_category="Information Disclosure", data_classification="restricted",
            externally_reachable=True, mfa_enforced=False, multi_tenant=True,
            manual_approval_gate=False, has_corroborating_cve=True,
        )
        self.assertTrue(0.0 < result["annual_likelihood"] <= 0.95)

    def test_unknown_stride_category_falls_back_to_default_base_rate(self):
        result = estimate_annualized_loss_exposure(
            stride_category="Not A Real Category", data_classification="internal",
            externally_reachable=False, mfa_enforced=False, multi_tenant=False,
            manual_approval_gate=False, has_corroborating_cve=False,
        )
        self.assertGreater(result["annual_likelihood"], 0.0)

    def test_calibration_note_documents_illustrative_constants(self):
        result = estimate_annualized_loss_exposure(
            stride_category="Spoofing", data_classification="internal",
            externally_reachable=False, mfa_enforced=False, multi_tenant=False,
            manual_approval_gate=False, has_corroborating_cve=False,
        )
        self.assertIn("not derived from this organization's own incident history", result["calibration_note"])

    def test_custom_calibration_is_respected(self):
        custom = RiskCalibration(default_records_at_risk=1)
        result = estimate_annualized_loss_exposure(
            stride_category="Spoofing", data_classification="public",
            externally_reachable=False, mfa_enforced=False, multi_tenant=False,
            manual_approval_gate=False, has_corroborating_cve=False,
            calibration=custom,
        )
        self.assertEqual(result["records_at_risk"], 1)
        self.assertIsNot(custom, DEFAULT_CALIBRATION)


if __name__ == "__main__":
    unittest.main()
