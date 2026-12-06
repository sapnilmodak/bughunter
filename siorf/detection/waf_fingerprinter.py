"""
WAF Fingerprinter - Differential response analysis for WAF/rate-limit detection

Fingerprints the WAF/CDN vendor sitting in front of a target by sending a
small, safe calibration probe set and inspecting response headers/body/status
for vendor signatures. Also distinguishes "target is rate-limiting us" from
"target is actually vulnerable", so callers can down-weight rather than
suppress findings collected while rate-limited.

Pure/stateless: takes already-fetched responses, does not perform any
network I/O itself (same "small stateless detector" pattern as
SSRFDetector/AccessControlDetector in this package).
"""

from typing import Any, Dict, List, Optional, Tuple
import re

from siorf.utils.http_client import HTTPResponse


class WAFFingerprinter:
    """
    Fingerprint the WAF/CDN vendor protecting a target, and detect
    rate-limiting so callers can adjust confidence rather than
    mistake "blocked by WAF/rate-limiter" for "not vulnerable".
    """

    # A small, safe, well-known set of classic WAF-trigger strings sent once
    # per scan as a calibration pass. These are not attack payloads in their
    # own right (no engine relies on these specific strings for detection) -
    # they exist purely to observe how the front-of-target infrastructure
    # reacts to obviously-malicious-shaped input.
    CALIBRATION_PAYLOADS: List[str] = [
        "' OR 1=1--",
        "<script>alert(1)</script>",
        "../../../etc/passwd",
        "; cat /etc/passwd",
        "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>",
    ]

    # vendor -> (header_name_patterns, header_value_patterns, body_patterns)
    VENDOR_SIGNATURES: Dict[str, Dict[str, List[str]]] = {
        "cloudflare": {
            "headers": [r"^cf-ray$", r"^cf-cache-status$", r"^cf-request-id$"],
            "header_values": [r"cloudflare"],
            "body": [r"cloudflare", r"attention required.*cloudflare", r"cf-error-details"],
        },
        "akamai": {
            "headers": [r"^akamai", r"^x-akamai"],
            "header_values": [r"akamaighost"],
            "body": [r"akamai", r"reference #\d+\.[0-9a-f]+"],
        },
        "aws_waf": {
            "headers": [r"^x-amzn-", r"^x-amz-cf-id$"],
            "header_values": [r"awselb", r"cloudfront"],
            "body": [r"request blocked", r"the request could not be satisfied"],
        },
        "modsecurity": {
            "headers": [r"^x-mod-security", r"^x-waf-status$"],
            "header_values": [r"mod_security", r"modsecurity"],
            "body": [r"mod_security", r"modsecurity", r"not acceptable.*mod_security"],
        },
        "sucuri": {
            "headers": [r"^x-sucuri-id$", r"^x-sucuri-cache$"],
            "header_values": [],
            "body": [r"sucuri website firewall", r"access denied.*sucuri"],
        },
        "imperva": {
            "headers": [r"^x-iinfo$"],
            "header_values": [r"incapsula"],
            "body": [r"incapsula", r"request unsuccessful.*incapsula"],
        },
        "f5_asm": {
            "headers": [r"^x-cnection$"],
            "header_values": [],
            "body": [r"the requested url was rejected", r"support id"],
        },
    }

    BLOCK_STATUS_CODES = {403, 406, 419, 429, 503}

    def fingerprint(
        self,
        baseline_response: Optional[HTTPResponse],
        probe_responses: List[Tuple[str, HTTPResponse]],
    ) -> Dict[str, Any]:
        """
        Fingerprint the WAF vendor from a baseline response plus a small set
        of (payload, response) calibration probes.

        Args:
            baseline_response: response to an innocuous/unmodified request
            probe_responses: list of (calibration_payload, response) pairs

        Returns:
            Dict with: waf_vendor (str|None), confidence (0.0-1.0),
            signals (List[str]), blocked_probe_count (int)
        """
        signals: List[str] = []
        vendor_scores: Dict[str, float] = {}
        blocked_probe_count = 0

        all_responses: List[Tuple[str, HTTPResponse]] = []
        if baseline_response is not None:
            all_responses.append(("__baseline__", baseline_response))
        all_responses.extend(probe_responses)

        for label, response in all_responses:
            if response is None:
                continue
            if label != "__baseline__" and response.status_code in self.BLOCK_STATUS_CODES:
                blocked_probe_count += 1

            headers = response.headers or {}
            body_sample = (response.body or b"")[:4000].decode("utf-8", errors="ignore")

            for vendor, sig in self.VENDOR_SIGNATURES.items():
                score = 0.0
                for header_name in headers.keys():
                    for pattern in sig["headers"]:
                        if re.search(pattern, header_name, re.IGNORECASE):
                            score = max(score, 0.9)
                            signals.append(f"{vendor}:header:{header_name}")
                for header_value in headers.values():
                    for pattern in sig["header_values"]:
                        if re.search(pattern, str(header_value), re.IGNORECASE):
                            score = max(score, 0.85)
                            signals.append(f"{vendor}:header_value:{pattern}")
                for pattern in sig["body"]:
                    if re.search(pattern, body_sample, re.IGNORECASE):
                        score = max(score, 0.75)
                        signals.append(f"{vendor}:body:{pattern}")

                if score > 0:
                    vendor_scores[vendor] = max(vendor_scores.get(vendor, 0.0), score)

        waf_vendor: Optional[str] = None
        confidence = 0.0
        if vendor_scores:
            waf_vendor = max(vendor_scores, key=vendor_scores.get)
            confidence = vendor_scores[waf_vendor]
        elif blocked_probe_count > 0:
            # Something is blocking calibration probes but we can't attribute
            # it to a known vendor - still useful signal for callers.
            waf_vendor = "generic"
            confidence = min(0.5 + 0.1 * blocked_probe_count, 0.8)
            signals.append(f"generic:blocked_probe_count:{blocked_probe_count}")

        return {
            "waf_vendor": waf_vendor,
            "confidence": round(confidence, 2),
            "signals": signals,
            "blocked_probe_count": blocked_probe_count,
            "probes_sent": len(probe_responses),
        }

    def is_rate_limited(self, responses: List[HTTPResponse]) -> bool:
        """
        Detect whether a sequence of responses shows rate-limiting behavior:
        429/Retry-After status codes, or a rising response-time trend across
        sequential requests (soft/silent throttling without an explicit
        status code).

        Args:
            responses: sequential HTTPResponse objects for the same endpoint

        Returns:
            True if the sequence looks rate-limited.
        """
        if not responses:
            return False

        for response in responses:
            if response is None:
                continue
            if response.status_code == 429:
                return True
            headers = response.headers or {}
            if any(h.lower() == "retry-after" for h in headers.keys()):
                return True

        timings = [r.elapsed_time for r in responses if r is not None and r.elapsed_time is not None]
        if len(timings) >= 4:
            midpoint = len(timings) // 2
            first_half_avg = sum(timings[:midpoint]) / midpoint
            second_half_avg = sum(timings[midpoint:]) / (len(timings) - midpoint)
            if first_half_avg > 0 and second_half_avg > first_half_avg * 2.5:
                return True

        return False

    def calibration_payloads(self) -> List[str]:
        """Return the fixed calibration payload set used by fingerprint()."""
        return list(self.CALIBRATION_PAYLOADS)
