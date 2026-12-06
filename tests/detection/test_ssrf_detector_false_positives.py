from siorf.detection.ssrf_detector import SSRFDetector


def test_cloud_metadata_still_detected_without_baseline():
    detector = SSRFDetector()
    result = detector.detect("Fetched from 169.254.169.254 metadata")
    assert result["is_ssrf"] is True
    assert result["category"] == "cloud_metadata"


def test_internal_ip_still_detected_without_baseline():
    detector = SSRFDetector()
    result = detector.detect("upstream host 10.0.0.5 responded")
    assert result["is_ssrf"] is True
    assert result["category"] == "internal_ip"


def test_generic_internal_word_in_baseline_is_not_flagged():
    """A page whose own copy always says 'Internal Server Error' or has
    <meta name="metadata"> markup shouldn't be reported as SSRF just because
    that word appears — it appeared in the untouched baseline too."""
    detector = SSRFDetector()
    baseline = "<html><head><meta name='metadata' content='x'></head><body>Internal tools</body></html>"
    response = baseline  # identical response for the SSRF-probe request
    result = detector.detect(response, baseline_text=baseline)
    assert result["is_ssrf"] is False


def test_generic_connection_refused_copy_in_baseline_is_not_flagged():
    detector = SSRFDetector()
    baseline = "Error: connection refused by upstream (this is a static error page)"
    result = detector.detect(baseline, baseline_text=baseline)
    assert result["is_ssrf"] is False


def test_new_internal_hostname_not_in_baseline_is_flagged():
    """A hostname that only shows up after injecting the SSRF payload (not
    present in the baseline response) is still real evidence."""
    detector = SSRFDetector()
    baseline = "<html><body>Welcome</body></html>"
    response = "<html><body>Welcome - proxied via admin.internal host</body></html>"
    result = detector.detect(response, baseline_text=baseline)
    assert result["is_ssrf"] is True
    assert result["category"] == "internal_hostname"


def test_new_connection_error_not_in_baseline_is_flagged():
    detector = SSRFDetector()
    baseline = "<html><body>Welcome</body></html>"
    response = "curl error: could not connect to host"
    result = detector.detect(response, baseline_text=baseline)
    assert result["is_ssrf"] is True
    assert result["category"] == "network_error"


def test_no_baseline_provided_falls_back_to_previous_behavior():
    """Callers that don't pass baseline_text (e.g. one-off manual checks)
    keep the original always-flag behavior for internal-host/error patterns."""
    detector = SSRFDetector()
    result = detector.detect("this system is for internal use only")
    assert result["is_ssrf"] is True
    assert result["category"] == "internal_hostname"
