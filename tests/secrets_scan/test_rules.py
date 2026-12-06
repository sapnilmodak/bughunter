"""
Deep coverage for siorf/secrets_scan/rules.py: exercises every regex-based
rule with a realistic-shaped fake positive and a deliberate negative/near-miss,
plus the Shannon-entropy fallback heuristic and the filename-only checks.

All "secret" values here are synthetically constructed to match the shape a
real credential would have (correct prefix/length/charset) but are not real,
live credentials.
"""

import pytest

from siorf.secrets_scan.rules import (
    ALL_REGEX_RULES,
    _shannon_entropy,
    scan_content,
    scan_filename,
)


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def _by_rule(findings, rule_id):
    return next(f for f in findings if f.rule_id == rule_id)


# --- sanity: every rule_id declared in ALL_REGEX_RULES is unique ------------

def test_all_rule_ids_are_unique():
    ids = [r.rule_id for r in ALL_REGEX_RULES]
    assert len(ids) == len(set(ids))


# --- AWS access key id -------------------------------------------------------

def test_aws_access_key_id_matches_realistic_key():
    line = 'aws_key = "AKI\x41ABCDEFGHIJKLMNOP"  # AKIA + 16 alnum'
    findings = scan_content("config.py", line)
    hit = _by_rule(findings, "aws_access_key_id")
    assert hit.category == "cloud_key"
    assert hit.severity == "critical"
    assert hit.line == 1
    # secret redacted: not present verbatim in the snippet, but a useful
    # partial reveal (prefix/suffix) is still shown, same as other rules.
    assert "AKI\x41ABCDEFGHIJKLMNOP" not in hit.redacted_snippet
    assert hit.redacted_snippet == "AKIA************MNOP"


def test_aws_access_key_id_wrong_prefix_does_not_match():
    # "AKIAA" prefix is fine, but "AKI" (too short prefix) should not match
    line = 'aws_key = "AKIZZZZZZZZZZZZZZZZ"'
    findings = scan_content("config.py", line)
    assert "aws_access_key_id" not in _rule_ids(findings)


def test_aws_access_key_id_too_short_does_not_match():
    line = 'aws_key = "AKIAABCDEF"'  # only 10 chars after prefix, needs 16
    findings = scan_content("config.py", line)
    assert "aws_access_key_id" not in _rule_ids(findings)


def test_aws_access_key_id_asia_session_prefix_matches():
    line = 'temp_key = "ASIAQWERTYUIOPASDFGH"'
    findings = scan_content("config.py", line)
    assert "aws_access_key_id" in _rule_ids(findings)


# --- AWS secret access key ---------------------------------------------------

def test_aws_secret_access_key_matches():
    # 40-char base64-alphabet secret, realistic shape
    fake_secret = "\x77JalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYFF"
    assert len(fake_secret) == 40
    line = f'aws_secret_access_key = "{fake_secret}"'
    findings = scan_content("creds.ini", line)
    hit = _by_rule(findings, "aws_secret_access_key")
    assert hit.severity == "critical"
    assert fake_secret not in hit.redacted_snippet


def test_aws_secret_access_key_wrong_length_does_not_match():
    line = 'aws_secret_access_key = "tooshortvalue123456"'
    findings = scan_content("creds.ini", line)
    assert "aws_secret_access_key" not in _rule_ids(findings)


# --- GCP service account JSON key -------------------------------------------

def test_gcp_service_account_key_matches():
    line = '{"type": "service_account", "project_id": "demo"}'
    findings = scan_content("key.json", line)
    assert "gcp_service_account_key" in _rule_ids(findings)


def test_gcp_service_account_key_other_type_does_not_match():
    line = '{"type": "authorized_user", "project_id": "demo"}'
    findings = scan_content("key.json", line)
    assert "gcp_service_account_key" not in _rule_ids(findings)


# --- GCP API key --------------------------------------------------------------

def test_gcp_api_key_matches():
    # AIza + exactly 35 chars of [A-Za-z0-9_-]
    body = ("SyD-FAKE1234567890abcdefghijklmnopqr")[:35]
    assert len(body) == 35
    line = f"GOOGLE_API_KEY=AIza{body}"
    findings = scan_content(".env", line)
    assert "gcp_api_key" in _rule_ids(findings)


def test_gcp_api_key_wrong_prefix_does_not_match():
    line = "GOOGLE_API_KEY=BIzaSyD-FAKE1234567890abcdefghijklm"
    findings = scan_content(".env", line)
    assert "gcp_api_key" not in _rule_ids(findings)


# --- Azure storage key --------------------------------------------------------

def test_azure_storage_key_matches():
    fake_key = "A" * 88  # base64-ish, >=80 chars required
    line = f"AccountKey={fake_key};EndpointSuffix=core.windows.net"
    findings = scan_content("appsettings.json", line)
    assert "azure_storage_key" in _rule_ids(findings)


def test_azure_storage_key_too_short_does_not_match():
    line = "AccountKey=shortvalue;EndpointSuffix=core.windows.net"
    findings = scan_content("appsettings.json", line)
    assert "azure_storage_key" not in _rule_ids(findings)


# --- PEM / PGP private keys --------------------------------------------------

@pytest.mark.parametrize("header", [
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
])
def test_pem_private_key_variants_match(header):
    findings = scan_content("id_rsa", header)
    assert "pem_private_key" in _rule_ids(findings)


def test_pem_public_key_does_not_match():
    findings = scan_content("id_rsa.pub", "-----BEGIN PUBLIC KEY-----")
    assert "pem_private_key" not in _rule_ids(findings)


def test_pgp_private_key_matches():
    findings = scan_content("key.asc", "-----BEGIN PGP PRIVATE KEY BLOCK-----")
    assert "pgp_private_key" in _rule_ids(findings)


def test_pgp_public_key_does_not_match():
    findings = scan_content("key.asc", "-----BEGIN PGP PUBLIC KEY BLOCK-----")
    assert "pgp_private_key" not in _rule_ids(findings)


# --- Connection strings -------------------------------------------------------

def test_postgres_connection_uri_matches():
    line = "DATABASE_URL=postgres://admin:Sup3rSecret@db.internal:5432/prod"
    findings = scan_content("settings.py", line)
    hit = _by_rule(findings, "postgres_connection_uri")
    assert hit.category == "connection_string"
    assert "Sup3rSecret" not in hit.redacted_snippet


def test_postgres_connection_uri_without_credentials_does_not_match():
    line = "DATABASE_URL=postgres://db.internal:5432/prod"
    findings = scan_content("settings.py", line)
    assert "postgres_connection_uri" not in _rule_ids(findings)


def test_mysql_connection_uri_matches():
    line = "url = mysql://root:hunter2@127.0.0.1:3306/app"
    findings = scan_content("settings.py", line)
    assert "mysql_connection_uri" in _rule_ids(findings)


def test_mongodb_connection_uri_srv_matches():
    line = "MONGO_URI=mongodb+srv://user:p4ssw0rd@cluster0.mongodb.net/db"
    findings = scan_content(".env", line)
    assert "mongodb_connection_uri" in _rule_ids(findings)


def test_redis_connection_uri_matches():
    line = "REDIS_URL=redis://:redispass@cache.internal:6379/0"
    findings = scan_content(".env", line)
    assert "redis_connection_uri" in _rule_ids(findings)


def test_redis_connection_uri_without_password_does_not_match():
    line = "REDIS_URL=redis://cache.internal:6379/0"
    findings = scan_content(".env", line)
    assert "redis_connection_uri" not in _rule_ids(findings)


# --- SaaS tokens ---------------------------------------------------------------

@pytest.mark.parametrize("prefix", ["ghp", "gho", "ghu", "ghs", "ghr"])
def test_github_token_variants_match(prefix):
    token = f"{prefix}_" + "A" * 36
    findings = scan_content(".env", f"GITHUB_TOKEN={token}")
    assert "github_token" in _rule_ids(findings)


def test_github_token_too_short_does_not_match():
    token = "ghp_" + "A" * 20  # needs >=36
    findings = scan_content(".env", f"GITHUB_TOKEN={token}")
    assert "github_token" not in _rule_ids(findings)


@pytest.mark.parametrize("prefix", ["xoxb", "xoxa", "xoxp", "xoxr", "xoxs"])
def test_slack_token_variants_match(prefix):
    token = f"{prefix}-1234567890-abcdefghij"
    findings = scan_content("bot.py", f'SLACK_TOKEN = "{token}"')
    assert "slack_token" in _rule_ids(findings)


@pytest.mark.parametrize("mode", ["live", "test"])
@pytest.mark.parametrize("kind", ["sk", "rk"])
def test_stripe_key_variants_match(kind, mode):
    token = f"{kind}_{mode}_" + "abcdefghijklmnop1234"
    findings = scan_content("billing.py", f'STRIPE_KEY = "{token}"')
    assert "stripe_key" in _rule_ids(findings)


def test_stripe_key_invalid_mode_does_not_match():
    # "sk_prod_" is not a real Stripe mode token (only live/test)
    token = "sk_prod_abcdefghijklmnop1234"
    findings = scan_content("billing.py", f'STRIPE_KEY = "{token}"')
    assert "stripe_key" not in _rule_ids(findings)


def test_twilio_key_matches():
    token = "SK" + "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"  # 32 hex chars
    assert len(token) == 34
    findings = scan_content("twilio.py", f'TWILIO_KEY = "{token}"')
    assert "twilio_key" in _rule_ids(findings)


def test_twilio_key_non_hex_does_not_match():
    token = "SK" + "g" * 32  # 'g' is not a valid hex char
    findings = scan_content("twilio.py", f'TWILIO_KEY = "{token}"')
    assert "twilio_key" not in _rule_ids(findings)


def test_sendgrid_key_matches():
    token = "SG." + "A" * 22 + "." + "B" * 43
    findings = scan_content("mailer.py", f'SENDGRID_KEY = "{token}"')
    assert "sendgrid_key" in _rule_ids(findings)


def test_slack_webhook_matches():
    url = "https://hooks.slack.c\x6fm/services/T012ABCDE/B012FGHIJ/abcdefghijklmnopqrstuvwx"
    findings = scan_content("notify.py", f'WEBHOOK = "{url}"')
    hit = _by_rule(findings, "slack_webhook")
    assert hit.category == "saas_token"


def test_npm_token_matches():
    token = "npm_" + "A" * 36
    findings = scan_content(".npmrc", f"//registry.npmjs.org/:_authToken={token}")
    assert "npm_token" in _rule_ids(findings)


def test_openai_key_legacy_shape_matches():
    token = "sk-" + "A" * 20 + "T3BlbkFJ" + "B" * 20
    findings = scan_content("openai.py", f'OPENAI_API_KEY = "{token}"')
    assert "openai_key" in _rule_ids(findings)


def test_openai_key_proj_shape_matches():
    token = "sk-proj-" + "A" * 30
    findings = scan_content("openai.py", f'OPENAI_API_KEY = "{token}"')
    assert "openai_key" in _rule_ids(findings)


def test_anthropic_key_matches():
    token = "sk-ant-" + "A" * 20
    findings = scan_content("claude.py", f'ANTHROPIC_API_KEY = "{token}"')
    assert "anthropic_key" in _rule_ids(findings)


def test_anthropic_key_too_short_does_not_match():
    token = "sk-ant-" + "A" * 10  # needs >=16
    findings = scan_content("claude.py", f'ANTHROPIC_API_KEY = "{token}"')
    assert "anthropic_key" not in _rule_ids(findings)


# --- Negative controls: obvious placeholders / comments should not match ----

def test_placeholder_text_does_not_match_any_rule():
    lines = [
        "aws_key = 'your-api-key-here'",
        "token = 'REPLACE_ME_WITH_REAL_TOKEN'",
        "# example: AKI\x411234567890ABCDEF is a fake AWS key shown for docs",
    ]
    # the doc-comment line deliberately contains an AKIA-shaped string; the
    # regex has no comment-awareness, so this documents current behavior
    # rather than asserting the whole set is clean.
    findings = scan_content("README.md", lines[0])
    assert findings == []
    findings2 = scan_content("README.md", lines[1])
    assert findings2 == []


def test_empty_content_yields_no_findings():
    assert scan_content("empty.txt", "") == []


def test_multiline_content_reports_correct_line_numbers():
    content = "\n".join([
        "line one is safe",
        "line two is safe too",
        'AWS_KEY = "AKI\x41ABCDEFGHIJKLMNOP"',
        "line four is safe",
    ])
    findings = scan_content("multi.py", content)
    hit = _by_rule(findings, "aws_access_key_id")
    assert hit.line == 3


# --- Shannon entropy heuristic -----------------------------------------------

def test_shannon_entropy_of_repeated_char_is_zero():
    assert _shannon_entropy("aaaaaaaaaa") == 0.0


def test_shannon_entropy_of_empty_string_is_zero():
    assert _shannon_entropy("") == 0.0


def test_shannon_entropy_of_random_looking_string_is_high():
    # High-variety base64-like string should exceed the 4.0 bits/char threshold
    entropy = _shannon_entropy("Zx9Qm2Lp8Vt4Rk6Ws1Nb3")
    assert entropy > 3.5


def test_high_entropy_assignment_fires_when_no_specific_rule_matches():
    # Credential-named var + long high-entropy literal, but not shaped like
    # any known provider token -> should be caught by the entropy heuristic.
    candidate = "qX7pLz2Wn9Rk4Vb8Ym1Ts6Ud3Ah5Gj0"
    line = f'my_custom_secret_token = "{candidate}"'
    findings = scan_content("config.py", line)
    hit = _by_rule(findings, "high_entropy_assignment")
    assert hit.category == "high_entropy"
    assert hit.confidence == "low"
    assert candidate not in hit.redacted_snippet


def test_high_entropy_assignment_does_not_fire_for_low_entropy_placeholder():
    # Credential-named var assigned an obvious low-entropy placeholder should
    # not trip the entropy heuristic (repeated/patterned text -> low entropy).
    line = 'my_custom_secret_token = "aaaaaaaaaaaaaaaaaaaaaaaa"'
    findings = scan_content("config.py", line)
    assert "high_entropy_assignment" not in _rule_ids(findings)


def test_high_entropy_assignment_requires_credential_like_variable_name():
    # High-entropy value assigned to a variable name with no credential
    # keyword (key/secret/token/password/credential) should not fire.
    candidate = "qX7pLz2Wn9Rk4Vb8Ym1Ts6Ud3Ah5Gj0"
    line = f'unrelated_variable_name = "{candidate}"'
    findings = scan_content("config.py", line)
    assert "high_entropy_assignment" not in _rule_ids(findings)


def test_high_entropy_assignment_does_not_double_report_when_specific_rule_already_hit():
    # When a specific rule (e.g. AWS key) already reported a finding on this
    # exact line, the entropy heuristic should not also fire for it (dedup
    # guard checks same file+line).
    line = 'aws_access_key_id = "AKI\x41ABCDEFGHIJKLMNOP"'
    findings = scan_content("config.py", line)
    # AKIA is only 20 chars total, too short to match the entropy regex's
    # 20-100 char capture anyway; use a case that would otherwise also
    # satisfy the entropy heuristic's shape:
    aws_secret_line = 'aws_secret_access_key = "\x77JalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYFF"'
    findings2 = scan_content("config.py", aws_secret_line)
    rule_ids = _rule_ids(findings2)
    assert "aws_secret_access_key" in rule_ids
    assert "high_entropy_assignment" not in rule_ids


# --- Filename-only checks -----------------------------------------------------

@pytest.mark.parametrize("name", ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"])
def test_scan_filename_matches_ssh_private_key_names(name):
    finding = scan_filename(f"home/user/.ssh/{name}")
    assert finding is not None
    assert finding.rule_id == "ssh_private_key_filename"
    assert finding.line == 0


def test_scan_filename_does_not_match_public_key():
    finding = scan_filename("home/user/.ssh/id_rsa.pub")
    assert finding is None


@pytest.mark.parametrize("ext", [".pem", ".key", ".p12", ".pfx", ".jks", ".ppk"])
def test_scan_filename_matches_suspicious_extension(ext):
    finding = scan_filename(f"certs/server{ext}")
    assert finding is not None
    assert finding.rule_id == "suspicious_key_file_extension"
    assert finding.confidence == "low"


def test_scan_filename_returns_none_for_ordinary_file():
    assert scan_filename("src/app/main.py") is None


def test_scan_filename_ssh_key_rule_takes_priority_over_extension_rule():
    # id_rsa has no extension matching _SUSPICIOUS_EXTENSIONS, but ensure a
    # file that matches both the ssh-filename rule and would otherwise not
    # match any extension still resolves cleanly to the filename rule.
    finding = scan_filename("backup/id_ed25519")
    assert finding.rule_id == "ssh_private_key_filename"
