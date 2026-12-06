"""
Deep tests for siorf/container/dockerfile_linter.py - one violating and one
compliant Dockerfile snippet per real implemented rule, asserting on the
specific rule_id/severity/line produced. Mirrors tests/sast/test_deep_rules.py's
rule-by-rule positive/negative structure.
"""

from siorf.container.dockerfile_linter import DockerfileLinter


def _lint(text):
    return DockerfileLinter().lint(text)


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def _by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


# --- missing_user / user_root (per build stage) -----------------------------

def test_missing_user_fires_when_no_user_instruction():
    findings = _lint("FROM debian:12\nRUN apt-get update\n")
    hits = _by_rule(findings, "missing_user")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert hits[0].line == 1


def test_missing_user_does_not_fire_when_user_set_to_non_root():
    findings = _lint("FROM debian:12\nUSER appuser\n")
    assert "missing_user" not in _rule_ids(findings)


def test_user_root_fires_for_explicit_root_username():
    findings = _lint("FROM debian:12\nUSER root\n")
    hits = _by_rule(findings, "user_root")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].line == 2
    # explicit USER root still means a USER instruction exists, so no
    # missing_user finding should also fire for this stage.
    assert "missing_user" not in _rule_ids(findings)


def test_user_root_fires_for_uid_zero():
    findings = _lint("FROM debian:12\nUSER 0\n")
    assert "user_root" in _rule_ids(findings)


def test_user_non_root_uid_does_not_fire_user_root():
    findings = _lint("FROM debian:12\nUSER 1000\n")
    assert "user_root" not in _rule_ids(findings)
    assert "missing_user" not in _rule_ids(findings)


def test_multistage_missing_user_only_flagged_for_stage_missing_it():
    """
    Multi-stage Dockerfile: first stage sets USER, final stage does not.
    Only the final (shipped) stage's lack of USER should be flagged - an
    earlier stage's USER must not suppress the later stage's finding.
    """
    dockerfile = (
        "FROM golang:1.22 AS builder\n"
        "USER builder\n"
        "RUN go build -o /app\n"
        "FROM debian:12\n"
        "COPY --from=builder /app /app\n"
    )
    findings = _lint(dockerfile)
    hits = _by_rule(findings, "missing_user")
    assert len(hits) == 1
    # line should point at the second FROM (line 4), not the first stage.
    assert hits[0].line == 4


def test_multistage_both_stages_set_user_no_missing_user_finding():
    dockerfile = (
        "FROM golang:1.22 AS builder\n"
        "USER builder\n"
        "RUN go build -o /app\n"
        "FROM debian:12\n"
        "USER appuser\n"
        "COPY --from=builder /app /app\n"
    )
    findings = _lint(dockerfile)
    assert "missing_user" not in _rule_ids(findings)


# --- unpinned_base_image / tag_not_digest_pinned ----------------------------

def test_unpinned_base_image_fires_for_latest_tag():
    findings = _lint("FROM debian:latest\nUSER appuser\n")
    hits = _by_rule(findings, "unpinned_base_image")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert hits[0].line == 1


def test_unpinned_base_image_fires_for_no_tag_at_all():
    findings = _lint("FROM debian\nUSER appuser\n")
    assert "unpinned_base_image" in _rule_ids(findings)


def test_tag_not_digest_pinned_fires_for_pinned_tag_without_digest():
    findings = _lint("FROM debian:12.5\nUSER appuser\n")
    hits = _by_rule(findings, "tag_not_digest_pinned")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert "unpinned_base_image" not in _rule_ids(findings)


def test_digest_pinned_image_triggers_neither_tag_rule():
    findings = _lint(
        "FROM debian@sha256:"
        + "a" * 64
        + "\nUSER appuser\n"
    )
    assert "unpinned_base_image" not in _rule_ids(findings)
    assert "tag_not_digest_pinned" not in _rule_ids(findings)


def test_scratch_base_image_is_exempt_from_pinning_rules():
    findings = _lint("FROM scratch\nUSER appuser\n")
    assert "unpinned_base_image" not in _rule_ids(findings)
    assert "tag_not_digest_pinned" not in _rule_ids(findings)


def test_registry_port_is_not_mistaken_for_a_tag():
    """
    myregistry.example.com:5000/app has no tag - the colon is a registry
    port separator, not a tag separator, so this must be treated as an
    UNPINNED (no tag) image, not tag-pinned.
    """
    findings = _lint("FROM myregistry.example.com:5000/app\nUSER appuser\n")
    assert "unpinned_base_image" in _rule_ids(findings)
    assert "tag_not_digest_pinned" not in _rule_ids(findings)


def test_registry_port_with_real_tag_is_correctly_tag_pinned():
    findings = _lint("FROM myregistry.example.com:5000/app:1.2.3\nUSER appuser\n")
    assert "tag_not_digest_pinned" in _rule_ids(findings)
    assert "unpinned_base_image" not in _rule_ids(findings)


# --- add_instead_of_copy ------------------------------------------------------

def test_add_instead_of_copy_fires_for_add_instruction():
    findings = _lint("FROM debian:12\nADD app.tar.gz /app/\nUSER appuser\n")
    hits = _by_rule(findings, "add_instead_of_copy")
    assert len(hits) == 1
    assert hits[0].severity == "low"
    assert hits[0].line == 2


def test_copy_instruction_does_not_fire_add_rule():
    findings = _lint("FROM debian:12\nCOPY app.tar.gz /app/\nUSER appuser\n")
    assert "add_instead_of_copy" not in _rule_ids(findings)


# --- pipe_to_shell -------------------------------------------------------------

def test_pipe_to_shell_fires_for_curl_pipe_bash():
    findings = _lint(
        "FROM debian:12\nRUN curl -sSL https://get.example.com | bash\nUSER appuser\n"
    )
    hits = _by_rule(findings, "pipe_to_shell")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].line == 2


def test_pipe_to_shell_fires_for_wget_pipe_sh():
    findings = _lint("FROM debian:12\nRUN wget -O- https://x.example.com | sh\nUSER appuser\n")
    assert "pipe_to_shell" in _rule_ids(findings)


def test_curl_downloaded_to_file_then_verified_does_not_fire():
    findings = _lint(
        "FROM debian:12\n"
        "RUN curl -sSL https://get.example.com/install.sh -o install.sh "
        "&& sha256sum -c install.sh.sha256 && bash install.sh\n"
        "USER appuser\n"
    )
    assert "pipe_to_shell" not in _rule_ids(findings)


# --- apt hygiene: apt_no_recommends_missing / apt_lists_not_cleaned ----------

def test_apt_no_recommends_missing_fires_without_flag():
    findings = _lint("FROM debian:12\nRUN apt-get install -y curl\nUSER appuser\n")
    hits = _by_rule(findings, "apt_no_recommends_missing")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert hits[0].line == 2


def test_apt_no_recommends_missing_does_not_fire_with_flag():
    findings = _lint(
        "FROM debian:12\n"
        "RUN apt-get install --no-install-recommends -y curl "
        "&& rm -rf /var/lib/apt/lists/*\n"
        "USER appuser\n"
    )
    assert "apt_no_recommends_missing" not in _rule_ids(findings)


def test_apt_lists_not_cleaned_fires_without_cleanup():
    findings = _lint(
        "FROM debian:12\n"
        "RUN apt-get install --no-install-recommends -y curl\n"
        "USER appuser\n"
    )
    hits = _by_rule(findings, "apt_lists_not_cleaned")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert hits[0].line == 2


def test_apt_lists_not_cleaned_does_not_fire_when_cleaned_up():
    findings = _lint(
        "FROM debian:12\n"
        "RUN apt-get install --no-install-recommends -y curl "
        "&& rm -rf /var/lib/apt/lists/*\n"
        "USER appuser\n"
    )
    assert "apt_lists_not_cleaned" not in _rule_ids(findings)


def test_apt_hygiene_rules_do_not_fire_when_no_apt_install_present():
    findings = _lint("FROM debian:12\nRUN echo hello\nUSER appuser\n")
    assert "apt_no_recommends_missing" not in _rule_ids(findings)
    assert "apt_lists_not_cleaned" not in _rule_ids(findings)


# --- missing_healthcheck ------------------------------------------------------

def test_missing_healthcheck_fires_when_absent():
    findings = _lint("FROM debian:12\nUSER appuser\n")
    hits = _by_rule(findings, "missing_healthcheck")
    assert len(hits) == 1
    assert hits[0].severity == "info"


def test_missing_healthcheck_does_not_fire_when_present():
    findings = _lint(
        "FROM debian:12\nUSER appuser\nHEALTHCHECK CMD curl -f http://localhost/ || exit 1\n"
    )
    assert "missing_healthcheck" not in _rule_ids(findings)


# --- sensitive_port_exposed ---------------------------------------------------

def test_sensitive_port_exposed_fires_for_ssh_port():
    findings = _lint("FROM debian:12\nEXPOSE 22\nUSER appuser\n")
    hits = _by_rule(findings, "sensitive_port_exposed")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert hits[0].line == 2


def test_sensitive_port_exposed_fires_for_db_port_among_multiple():
    findings = _lint("FROM debian:12\nEXPOSE 8080 5432/tcp\nUSER appuser\n")
    hits = _by_rule(findings, "sensitive_port_exposed")
    assert len(hits) == 1
    assert "5432" in hits[0].description


def test_sensitive_port_exposed_does_not_fire_for_normal_app_port():
    findings = _lint("FROM debian:12\nEXPOSE 8080\nUSER appuser\n")
    assert "sensitive_port_exposed" not in _rule_ids(findings)


def test_expose_non_numeric_token_is_ignored_not_crashed_on():
    findings = _lint("FROM debian:12\nEXPOSE $PORT\nUSER appuser\n")
    assert "sensitive_port_exposed" not in _rule_ids(findings)


# --- possible_hardcoded_secret -------------------------------------------------

def test_possible_hardcoded_secret_fires_for_env_api_key_literal():
    findings = _lint("FROM debian:12\nENV API_KEY=sk_liv\x65_abcdef1234567890\nUSER appuser\n")
    hits = _by_rule(findings, "possible_hardcoded_secret")
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert hits[0].line == 2


def test_possible_hardcoded_secret_fires_for_arg_password_literal():
    findings = _lint("FROM debian:12\nARG DB_PASSWORD=hunter2\nUSER appuser\n")
    assert "possible_hardcoded_secret" in _rule_ids(findings)


def test_possible_hardcoded_secret_does_not_fire_for_build_arg_reference():
    findings = _lint(
        "FROM debian:12\nARG API_KEY\nENV API_KEY=$API_KEY\nUSER appuser\n"
    )
    assert "possible_hardcoded_secret" not in _rule_ids(findings)


def test_possible_hardcoded_secret_does_not_fire_for_non_secret_var_name():
    findings = _lint("FROM debian:12\nENV APP_ENV=production\nUSER appuser\n")
    assert "possible_hardcoded_secret" not in _rule_ids(findings)


def test_possible_hardcoded_secret_detects_second_var_on_multi_var_line():
    """
    ENV supports `ENV FOO=bar API_KEY=sk_live_xxx` on one line - the secret
    must be caught even when it's not the first KEY=VALUE pair.
    """
    findings = _lint(
        "FROM debian:12\nENV FOO=bar API_KEY=sk_liv\x65_1234567890abcdef\nUSER appuser\n"
    )
    hits = _by_rule(findings, "possible_hardcoded_secret")
    assert len(hits) == 1
    assert "API_KEY" in hits[0].description


# --- aggregate: zero-issue Dockerfile / multi-stage combined ------------------

def test_fully_compliant_dockerfile_produces_zero_findings():
    dockerfile = (
        "FROM debian:12.5@sha256:" + "b" * 64 + "\n"
        "RUN apt-get install --no-install-recommends -y curl "
        "&& rm -rf /var/lib/apt/lists/*\n"
        "COPY app.py /app/app.py\n"
        "HEALTHCHECK CMD curl -f http://localhost/ || exit 1\n"
        "EXPOSE 8080\n"
        "USER appuser\n"
    )
    findings = _lint(dockerfile)
    assert findings == []


def test_multistage_dockerfile_aggregates_findings_from_both_stages():
    dockerfile = (
        "FROM golang:latest AS builder\n"
        "RUN go build -o /app\n"
        "FROM debian:12\n"
        "ADD app.tar.gz /app/\n"
        "USER root\n"
    )
    findings = _lint(dockerfile)
    rule_ids = _rule_ids(findings)
    # builder stage: unpinned (latest) + missing_user
    assert "unpinned_base_image" in rule_ids
    assert "missing_user" in rule_ids
    # final stage: ADD instead of COPY + explicit root user
    assert "add_instead_of_copy" in rule_ids
    assert "user_root" in rule_ids
    # final stage sets USER root explicitly, so no missing_user for it -
    # but builder stage never set USER, so exactly one missing_user total.
    assert len(_by_rule(findings, "missing_user")) == 1


def test_lint_returns_dockerfile_finding_dataclass_instances():
    from siorf.container.models import DockerfileFinding
    findings = _lint("FROM debian:latest\n")
    assert all(isinstance(f, DockerfileFinding) for f in findings)
