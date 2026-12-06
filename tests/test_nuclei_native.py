import unittest
from unittest.mock import AsyncMock

from siorf.scanner_modules import nuclei_native
from siorf.utils.http_client import HTTPResponse


def _response(body: bytes, status_code: int = 200, headers=None) -> HTTPResponse:
    return HTTPResponse(status_code=status_code, headers=headers or {}, body=body, url="http://example.com/", elapsed_time=0.1)


class TestNucleiNativeParsing(unittest.TestCase):
    def test_template_tags_parses_csv_string(self):
        template = {"info": {"tags": "cve,rce,exposure"}}
        self.assertEqual(nuclei_native.template_tags(template), ["cve", "rce", "exposure"])

    def test_template_tags_parses_list(self):
        template = {"info": {"tags": ["cve", "rce"]}}
        self.assertEqual(nuclei_native.template_tags(template), ["cve", "rce"])

    def test_template_severity_defaults_to_info(self):
        self.assertEqual(nuclei_native.template_severity({"info": {}}), "info")

    def test_template_severity_rejects_unknown_value(self):
        self.assertEqual(nuclei_native.template_severity({"info": {"severity": "apocalyptic"}}), "info")

    def test_is_supported_false_without_http_block(self):
        self.assertFalse(nuclei_native.is_supported({"id": "x", "info": {}}))

    def test_is_supported_false_without_matchers(self):
        template = {"id": "x", "info": {}, "http": [{"method": "GET", "path": ["{{BaseURL}}"]}]}
        self.assertFalse(nuclei_native.is_supported(template))

    def test_is_supported_false_for_dsl_matcher(self):
        template = {
            "id": "x", "info": {},
            "http": [{"matchers": [{"type": "dsl", "dsl": ["status_code == 200"]}]}],
        }
        self.assertFalse(nuclei_native.is_supported(template))

    def test_is_supported_true_for_word_matcher(self):
        template = {
            "id": "x", "info": {},
            "http": [{"matchers": [{"type": "word", "words": ["admin"]}]}],
        }
        self.assertTrue(nuclei_native.is_supported(template))

    def test_is_supported_false_for_flow_directive(self):
        """Regression test: CVE-2021-37598.yaml (real template from
        github.com/projectdiscovery/nuclei-templates) uses
        flow: http(1) && http(2) where block 1 is only a precondition gate
        (matches on 404, internal: true) and block 2 is the real check.
        Evaluating block 1 alone as a full match produced a false positive
        against a live test target - flow-based templates must be rejected
        as unsupported, not partially evaluated."""
        template = {
            "id": "CVE-2021-37598",
            "info": {"severity": "medium"},
            "flow": "http(1) && http(2)",
            "http": [
                {
                    "method": "GET",
                    "path": ["{{BaseURL}}/wp-json"],
                    "matchers": [{"type": "status", "status": [403, 404], "internal": True}],
                },
                {
                    "method": "GET",
                    "path": ["{{BaseURL}}/wp-json?"],
                    "matchers-condition": "and",
                    "matchers": [
                        {"type": "word", "part": "body", "words": ['"name":'], "condition": "and"},
                        {"type": "word", "part": "header", "words": ["application/json"]},
                        {"type": "status", "status": [200]},
                    ],
                },
            ],
        }
        self.assertFalse(nuclei_native.is_supported(template))

    def test_is_supported_false_for_internal_matcher_without_flow(self):
        """internal: true is rejected on its own too, not just when paired
        with flow: - it always means "gate for a later step", regardless."""
        template = {
            "id": "x", "info": {},
            "http": [{"matchers": [{"type": "status", "status": [200], "internal": True}]}],
        }
        self.assertFalse(nuclei_native.is_supported(template))


class TestNucleiNativeMatchers(unittest.TestCase):
    def test_word_matcher_or_condition(self):
        matcher = {"type": "word", "words": ["foo", "bar"], "condition": "or"}
        response = _response(b"contains bar somewhere")
        self.assertTrue(nuclei_native.evaluate_matcher(matcher, response))

    def test_word_matcher_and_condition_requires_all(self):
        matcher = {"type": "word", "words": ["foo", "bar"], "condition": "and"}
        response = _response(b"contains bar only")
        self.assertFalse(nuclei_native.evaluate_matcher(matcher, response))

    def test_word_matcher_negative(self):
        matcher = {"type": "word", "words": ["error"], "negative": True}
        response = _response(b"all good here")
        self.assertTrue(nuclei_native.evaluate_matcher(matcher, response))

    def test_regex_matcher(self):
        matcher = {"type": "regex", "regex": [r"version=\d+\.\d+"]}
        response = _response(b"app version=1.4 running")
        self.assertTrue(nuclei_native.evaluate_matcher(matcher, response))

    def test_regex_matcher_invalid_pattern_does_not_crash(self):
        matcher = {"type": "regex", "regex": [r"("]}  # unbalanced group
        response = _response(b"whatever")
        self.assertFalse(nuclei_native.evaluate_matcher(matcher, response))

    def test_status_matcher(self):
        matcher = {"type": "status", "status": [200, 302]}
        self.assertTrue(nuclei_native.evaluate_matcher(matcher, _response(b"", status_code=302)))
        self.assertFalse(nuclei_native.evaluate_matcher(matcher, _response(b"", status_code=404)))

    def test_size_matcher(self):
        matcher = {"type": "size", "size": [5]}
        self.assertTrue(nuclei_native.evaluate_matcher(matcher, _response(b"12345")))

    def test_word_matcher_part_header(self):
        matcher = {"type": "word", "words": ["nginx"], "part": "header"}
        response = _response(b"body has nothing", headers={"Server": "nginx/1.18"})
        self.assertTrue(nuclei_native.evaluate_matcher(matcher, response))
        # Same word only in body, part=header, must NOT match.
        response2 = _response(b"nginx mentioned in body", headers={"Server": "apache"})
        self.assertFalse(nuclei_native.evaluate_matcher(matcher, response2))

    def test_matchers_condition_and_requires_all_matchers(self):
        block = {
            "matchers-condition": "and",
            "matchers": [
                {"type": "status", "status": [200]},
                {"type": "word", "words": ["welcome"]},
            ],
        }
        self.assertTrue(nuclei_native.evaluate_matchers(block, _response(b"welcome page", status_code=200)))
        self.assertFalse(nuclei_native.evaluate_matchers(block, _response(b"welcome page", status_code=404)))

    def test_matchers_condition_or_default(self):
        block = {
            "matchers": [
                {"type": "status", "status": [999]},
                {"type": "word", "words": ["welcome"]},
            ],
        }
        self.assertTrue(nuclei_native.evaluate_matchers(block, _response(b"welcome page", status_code=200)))


class TestNucleiNativeVariableResolution(unittest.TestCase):
    def test_resolve_base_url(self):
        result = nuclei_native._resolve_variables("{{BaseURL}}/admin/config.php", "http://example.com")
        self.assertEqual(result, "http://example.com/admin/config.php")

    def test_resolve_hostname(self):
        result = nuclei_native._resolve_variables("Host: {{Hostname}}", "http://example.com:8080/path")
        self.assertEqual(result, "Host: example.com:8080")


class TestNucleiNativeEvaluateTemplate(unittest.IsolatedAsyncioTestCase):
    async def test_evaluate_template_returns_match_evidence(self):
        template = {
            "id": "test-exposed-config",
            "info": {"name": "Exposed Config", "severity": "high"},
            "http": [
                {
                    "method": "GET",
                    "path": ["{{BaseURL}}/config.php"],
                    "matchers-condition": "and",
                    "matchers": [
                        {"type": "status", "status": [200]},
                        {"type": "word", "words": ["DB_PASSWORD"]},
                    ],
                }
            ],
        }
        http_client = AsyncMock()
        http_client._request = AsyncMock(
            return_value=_response(b"DB_PASSWORD=secret123", status_code=200)
        )

        result = await nuclei_native.evaluate_template(http_client, template, "http://example.com")

        self.assertIsNotNone(result)
        self.assertEqual(result["matched_status"], 200)
        http_client._request.assert_called_once()
        call_args = http_client._request.call_args
        self.assertEqual(call_args[0][0], "GET")
        self.assertEqual(call_args[0][1], "http://example.com/config.php")

    async def test_evaluate_template_returns_none_when_no_match(self):
        template = {
            "id": "test-no-match",
            "info": {},
            "http": [
                {
                    "matchers": [{"type": "status", "status": [500]}],
                }
            ],
        }
        http_client = AsyncMock()
        http_client._request = AsyncMock(return_value=_response(b"ok", status_code=200))

        result = await nuclei_native.evaluate_template(http_client, template, "http://example.com")

        self.assertIsNone(result)

    async def test_evaluate_template_swallows_request_errors_and_continues(self):
        template = {
            "id": "test-error-handling",
            "info": {},
            "http": [{"matchers": [{"type": "status", "status": [200]}]}],
        }
        http_client = AsyncMock()
        http_client._request = AsyncMock(side_effect=Exception("connection refused"))

        result = await nuclei_native.evaluate_template(http_client, template, "http://example.com")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
