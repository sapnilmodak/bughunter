# Phase 4B security tests

The focused SQLite test verifies workspace isolation, cursor progression, full-chain integrity under filtering, and detection of an altered event outside the result page. It also verifies that listing an expired campaign's audit trail by itself leaves the campaign status untouched.

Run the focused test and Reasoning regression tests with `python -m pytest tests/test_campaign_audit_trail.py tests/reasoning -q -rs`. The latest run yielded 33 passes and two skips. The full campaign integration suite stopped at the native cryptography import under Windows application control. The skipped Reasoning suites require a functioning API dependency stack and a disposable PostgreSQL instance.

Migration revision 034 succeeded against a fresh local SQLite database. The frontend TypeScript check passed. HTTP permission and rate-limit behavior, browser downloads, and live PKI and session workflows have not been verified in this run.
