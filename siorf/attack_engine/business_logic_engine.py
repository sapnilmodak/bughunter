"""
Business Logic Engine - automated abuse testing for workflow-dependent
vulnerability classes generic scanners rarely attempt: price/quantity
manipulation, coupon/discount stacking, negative-value abuse, and
workflow step-skipping.

Template-driven by design: this class of testing is inherently
target-specific (there is no universal field name for "price" or
"quantity" across applications), so callers supply a request_template and
a field_map identifying which keys to manipulate - the same convention
p4_handlers.py's run_race_condition already uses for target_url/
request_body rather than trying to infer field shapes automatically. This
is not a zero-configuration engine and should not be presented as one.
"""

import copy
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


class BusinessLogicEngine:
    """Template-driven business-logic abuse testing engine."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

    async def cleanup(self) -> None:
        await self.http_client.close()

    async def close(self) -> None:
        await self.cleanup()

    def _headers(self, auth_header: Optional[str]) -> Optional[Dict[str, str]]:
        return {"Authorization": auth_header} if auth_header else None

    async def _post(
        self, endpoint: str, body: Dict[str, Any], auth_header: Optional[str], session_id: Optional[str]
    ) -> Optional[HTTPResponse]:
        try:
            return await self.http_client.post(
                endpoint, data=body, headers=self._headers(auth_header), session_id=session_id
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Business-logic probe request failed: {exc}")
            return None

    def _outcome_changed_favorably(self, baseline: HTTPResponse, test: HTTPResponse) -> bool:
        """
        Both requests succeeding (2xx) with a materially different response
        body is the signal that the manipulated field actually took effect
        server-side, rather than being silently clamped/rejected while
        still returning 200 (a common false-negative trap for this class of
        test - a 200 alone does not prove the manipulated value was honored).
        """
        if baseline.status_code >= 300 or test.status_code >= 300:
            return False
        baseline_body = (baseline.body or b"").decode("utf-8", errors="ignore")
        test_body = (test.body or b"").decode("utf-8", errors="ignore")
        return baseline_body != test_body

    # ─────────────────────────── price / quantity ───────────────────────────

    async def test_price_manipulation(
        self,
        checkout_endpoint: str,
        request_template: Dict[str, Any],
        field_map: Dict[str, str],
        auth_header: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Requires field_map['price'] to identify the price field in
        request_template. Submits the unmodified template as baseline, then
        a copy with the price field driven to zero/negative/fractional-cent
        values and checks whether the manipulated value was accepted and
        changed the server's response (rather than being clamped server-side).
        """
        is_valid, reason = await self.base.validate_scope(checkout_endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        price_field = field_map.get("price")
        if not price_field or price_field not in request_template:
            self.logger.debug("test_price_manipulation: field_map['price'] missing or not present in request_template")
            return []

        baseline = await self._post(checkout_endpoint, request_template, auth_header, session_id)
        if baseline is None or baseline.status_code >= 400:
            return []

        findings: List[Dict[str, Any]] = []
        probe_values = [
            ("zero_price", 0),
            ("negative_price", -1),
            ("fractional_cent_price", 0.001),
        ]
        for label, probe_value in probe_values:
            manipulated = copy.deepcopy(request_template)
            manipulated[price_field] = probe_value
            response = await self._post(checkout_endpoint, manipulated, auth_header, session_id)
            if response is None:
                continue
            if self._outcome_changed_favorably(baseline, response):
                findings.append({
                    "vulnerability": "business_logic_price_manipulation",
                    "endpoint": checkout_endpoint,
                    "confidence": 0.7,
                    "severity": "high",
                    "evidence": {
                        "technique": label,
                        "price_field": price_field,
                        "probe_value": probe_value,
                        "baseline_status": baseline.status_code,
                        "probe_status": response.status_code,
                        "description": f"Submitting {price_field}={probe_value} was accepted (status "
                                       f"{response.status_code}) and changed the server response versus "
                                       f"the baseline, suggesting the server trusts a client-supplied price "
                                       f"rather than recalculating it from the catalog.",
                    },
                })
        return findings

    async def test_negative_quantity(
        self,
        checkout_endpoint: str,
        request_template: Dict[str, Any],
        field_map: Dict[str, str],
        auth_header: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Requires field_map['quantity']. Probes negative and zero quantity values."""
        is_valid, reason = await self.base.validate_scope(checkout_endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        qty_field = field_map.get("quantity")
        if not qty_field or qty_field not in request_template:
            self.logger.debug("test_negative_quantity: field_map['quantity'] missing or not present in request_template")
            return []

        baseline = await self._post(checkout_endpoint, request_template, auth_header, session_id)
        if baseline is None or baseline.status_code >= 400:
            return []

        findings: List[Dict[str, Any]] = []
        for label, probe_value in (("negative_quantity", -1), ("zero_quantity", 0)):
            manipulated = copy.deepcopy(request_template)
            manipulated[qty_field] = probe_value
            response = await self._post(checkout_endpoint, manipulated, auth_header, session_id)
            if response is None:
                continue
            if self._outcome_changed_favorably(baseline, response):
                findings.append({
                    "vulnerability": "business_logic_negative_quantity",
                    "endpoint": checkout_endpoint,
                    "confidence": 0.7,
                    "severity": "high",
                    "evidence": {
                        "technique": label,
                        "quantity_field": qty_field,
                        "probe_value": probe_value,
                        "baseline_status": baseline.status_code,
                        "probe_status": response.status_code,
                        "description": f"Submitting {qty_field}={probe_value} was accepted, which for a "
                                       f"negative quantity can be used to reduce an order total (or invert "
                                       f"a refund/credit calculation) below what a legitimate order allows.",
                    },
                })
        return findings

    # ─────────────────────────── coupon stacking ───────────────────────────

    async def test_coupon_stacking(
        self,
        checkout_endpoint: str,
        request_template: Dict[str, Any],
        field_map: Dict[str, str],
        coupon_codes: List[str],
        auth_header: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Requires field_map['coupon'] and at least two coupon_codes (each
        individually valid for this account/cart). Submits them stacked
        (as a list, and as a comma-joined string, since applications vary
        in how they accept multiple codes) and checks whether the response
        indicates more than one discount was applied.
        """
        is_valid, reason = await self.base.validate_scope(checkout_endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        coupon_field = field_map.get("coupon")
        if not coupon_field or len(coupon_codes) < 2:
            self.logger.debug("test_coupon_stacking: field_map['coupon'] missing or fewer than 2 coupon_codes supplied")
            return []

        single_baseline = copy.deepcopy(request_template)
        single_baseline[coupon_field] = coupon_codes[0]
        baseline = await self._post(checkout_endpoint, single_baseline, auth_header, session_id)
        if baseline is None or baseline.status_code >= 400:
            return []

        findings: List[Dict[str, Any]] = []
        stacked_variants: List[tuple] = [
            ("list_of_codes", coupon_codes),
            ("comma_joined_codes", ",".join(coupon_codes)),
        ]
        for label, stacked_value in stacked_variants:
            manipulated = copy.deepcopy(request_template)
            manipulated[coupon_field] = stacked_value
            response = await self._post(checkout_endpoint, manipulated, auth_header, session_id)
            if response is None:
                continue
            if self._outcome_changed_favorably(baseline, response):
                findings.append({
                    "vulnerability": "business_logic_coupon_stacking",
                    "endpoint": checkout_endpoint,
                    "confidence": 0.6,
                    "severity": "medium",
                    "evidence": {
                        "technique": label,
                        "coupon_field": coupon_field,
                        "stacked_codes": coupon_codes,
                        "single_coupon_status": baseline.status_code,
                        "stacked_status": response.status_code,
                        "description": f"Submitting multiple coupon codes ({label}) produced a response "
                                       f"different from applying a single code, which needs manual "
                                       f"verification of whether the discount total exceeds what a single "
                                       f"code should allow.",
                    },
                })
        return findings

    # ─────────────────────────── workflow step-skipping ───────────────────────────

    async def test_workflow_skip(
        self,
        workflow_steps: List[str],
        auth_header: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Requires an ordered list of step URLs (e.g. [cart, shipping,
        payment, confirm]). Requests the LAST step directly, with a fresh
        session/no prior steps completed, and checks whether it succeeds -
        which would mean the workflow does not enforce that earlier steps
        were actually completed first.
        """
        if len(workflow_steps) < 2:
            self.logger.debug("test_workflow_skip: requires at least 2 workflow_steps")
            return []

        final_step = workflow_steps[-1]
        is_valid, reason = await self.base.validate_scope(final_step)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        try:
            response = await self.http_client.get(
                final_step, headers=self._headers(auth_header), session_id=session_id
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Workflow-skip probe request failed: {exc}")
            return []

        if response.status_code < 300:
            return [{
                "vulnerability": "business_logic_workflow_step_skip",
                "endpoint": final_step,
                "confidence": 0.55,
                "severity": "medium",
                "evidence": {
                    "technique": "direct_final_step_access",
                    "workflow_steps": workflow_steps,
                    "final_step_status": response.status_code,
                    "description": f"Requesting the final workflow step ({final_step}) directly, without "
                                   f"completing the {len(workflow_steps) - 1} step(s) before it, returned "
                                   f"a non-error status. This is a behavioral signal that the workflow may "
                                   f"not enforce step order server-side - manual verification is needed to "
                                   f"confirm whether the step actually completed or just rendered a page.",
                },
            }]
        return []
