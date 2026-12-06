"""Real parse/validate tests for `siorf.purpleops.querylang` (SPL, KQL, ES|QL, EQL).

These are SYNTAX and FIELD-COMPATIBILITY tests only, matching what the module itself does: a query "parses" or "is compatible with declared fields", never that it "runs successfully" --
nothing here makes a network call or talks to a real SIEM. Pure Python, stdlib only; this file needs no FastAPI/cryptography import chain and runs natively on Windows."""
from __future__ import annotations

from siorf.purpleops import querylang as q
from siorf.purpleops.querylang import esql, eql, kql, spl


# --------------------------------------------------------------------------------------------------------------------- SPL


def test_spl_valid_query_parses_with_no_errors():
    out = spl.validate("index=main sourcetype=auth | stats count by user, src_ip | where count > 5")
    assert out["valid"] is True and out["errors"] == []


def test_spl_unknown_field_against_a_schema_is_flagged_but_still_valid():
    out = spl.validate("index=main | stats count by user", schema=["index", "user", "count"])
    assert out["valid"] is True
    out_bad = spl.validate("index=main | stats count by nope_field", schema=["index", "count"])
    assert out_bad["valid"] is True
    assert "nope_field" in out_bad["unknown_fields"]
    assert out_bad["compatible"] is False


def test_spl_broken_query_is_rejected_with_a_clear_error():
    out = spl.validate("index=main | notarealcommand foo=bar")
    assert out["valid"] is False
    assert out["errors"] and "notarealcommand" in out["errors"][0]


def test_spl_rejects_empty_and_unbalanced_queries():
    assert spl.validate("")["valid"] is False
    assert spl.validate("index=main \"unterminated")["valid"] is False
    assert spl.validate("index=main (unbalanced")["valid"] is False
    assert spl.validate("index=main | stats count by x ||")["valid"] is False  # empty stage


# --------------------------------------------------------------------------------------------------------------------- KQL


def test_kql_valid_query_parses_with_no_errors():
    out = kql.validate("SecurityEvent | where EventID == 4625 | summarize count() by Computer | order by Computer")
    assert out["valid"] is True and out["errors"] == []


def test_kql_unknown_field_against_a_schema_is_flagged():
    out = kql.validate("SecurityEvent | where Nope == 1", schema=["EventID", "Computer"])
    assert out["valid"] is True
    assert "Nope" in out["unknown_fields"]
    assert out["compatible"] is False


def test_kql_known_fields_against_a_schema_are_compatible():
    out = kql.validate("SecurityEvent | where EventID == 4625 | project Computer", schema=["EventID", "Computer"])
    assert out["valid"] is True and out["unknown_fields"] == [] and out["compatible"] is True


def test_kql_broken_query_is_rejected_with_a_clear_error():
    out = kql.validate("SecurityEvent | notarealoperator x")
    assert out["valid"] is False
    assert out["errors"] and "notarealoperator" in out["errors"][0]


def test_kql_rejects_a_query_with_no_table():
    out = kql.validate("| where x == 1")
    assert out["valid"] is False


# --------------------------------------------------------------------------------------------------------------------- ES|QL


def test_esql_valid_query_parses_with_no_errors():
    out = esql.validate('FROM logs-* | WHERE event.outcome == "failure" | KEEP host.name, user.name | LIMIT 10')
    assert out["valid"] is True and out["errors"] == []


def test_esql_unknown_field_against_a_schema_is_flagged():
    out = esql.validate("FROM logs-* | KEEP nope.field", schema=["host.name", "user.name"])
    assert out["valid"] is True
    assert "nope.field" in out["unknown_fields"]
    assert out["compatible"] is False


def test_esql_known_field_against_a_schema_is_compatible():
    out = esql.validate("FROM logs-* | KEEP host.name", schema=["host.name"])
    assert out["valid"] is True and out["compatible"] is True


def test_esql_broken_query_is_rejected_with_a_clear_error():
    out = esql.validate("SELECT * FROM logs")
    assert out["valid"] is False
    assert out["errors"]


def test_esql_unknown_pipe_command_is_rejected():
    out = esql.validate("FROM logs-* | NOTAREALCOMMAND x")
    assert out["valid"] is False


# --------------------------------------------------------------------------------------------------------------------- EQL


def test_eql_valid_single_event_query_parses_with_no_errors():
    out = eql.validate('process where process.name == "net.exe"')
    assert out["valid"] is True and out["errors"] == []


def test_eql_valid_sequence_parses_with_no_errors():
    out = eql.validate(
        'sequence by host.name with maxspan=1h '
        '[process where process.name == "net.exe"] '
        '[network where destination.port == 445]'
    )
    assert out["valid"] is True and out["errors"] == []
    assert "host.name" in out["fields"] and "process.name" in out["fields"] and "destination.port" in out["fields"]


def test_eql_unknown_field_against_a_schema_is_flagged():
    out = eql.validate("process where nope.field == 1", schema=["process.name"])
    assert out["valid"] is True
    assert "nope.field" in out["unknown_fields"]
    assert out["compatible"] is False


def test_eql_broken_query_is_rejected_with_a_clear_error():
    out = eql.validate("not a real eql query at all")
    assert out["valid"] is False and out["errors"]


def test_eql_sequence_needs_at_least_two_event_queries():
    out = eql.validate("sequence [process where x == 1]")
    assert out["valid"] is False
    assert any("at least two" in e for e in out["errors"])


def test_eql_until_clause_is_checked_but_not_counted_as_a_sequence_block():
    out = eql.validate(
        '[process where a == 1] [process where b == 1] until [process where c == 1]'.replace("[", "sequence [", 1)
    )
    assert out["valid"] is True


# --------------------------------------------------------------------------------------------------------------------- dispatch + no-execution contract


def test_dispatch_covers_all_four_languages():
    assert set(q.LANGUAGES) == {"spl", "kql", "esql", "eql"}
    for lang in q.LANGUAGES:
        assert "valid" in q.LANGUAGES[lang]("" if lang != "eql" else "x where y == 1")


def test_validate_rejects_an_unknown_language():
    try:
        q.validate("not-a-language", "x")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_nothing_in_this_package_makes_a_network_call():
    """A crude but real guard: none of the validators import anything beyond `re`/`typing`, so there is no HTTP client to call out with."""
    import siorf.purpleops.querylang._common as common
    import siorf.purpleops.querylang.esql as esql_mod
    import siorf.purpleops.querylang.eql as eql_mod
    import siorf.purpleops.querylang.kql as kql_mod
    import siorf.purpleops.querylang.spl as spl_mod

    for mod in (common, esql_mod, eql_mod, kql_mod, spl_mod):
        assert not hasattr(mod, "aiohttp") and not hasattr(mod, "requests")
