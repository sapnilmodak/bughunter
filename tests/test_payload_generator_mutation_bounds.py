import sys

from siorf.attack_engine.payload_generator import PayloadGenerator


def test_unlimited_depth_does_not_exceed_recursion_limit():
    """Regression test: mutation_depth='unlimited' resolves to depth=999999
    (see _calculate_mutation_depth), and the basic-mutation fallback used to
    recurse once per generated mutation at every one of those levels —
    RecursionError well before any base case. _MAX_BASIC_MUTATION_DEPTH must
    keep actual recursion shallow regardless of the requested depth."""
    pg = PayloadGenerator(config={"mutation": {"depth": "unlimited"}})
    pg.limitless_mutator = None  # force the basic-mutation fallback path

    result = pg._mutate_payload("<script>alert(1)</script>", "html-text", 999999)

    assert isinstance(result, list)
    assert len(result) > 0


def test_unlimited_depth_output_is_bounded():
    pg = PayloadGenerator(config={"mutation": {"depth": "unlimited"}})
    pg.limitless_mutator = None

    result = pg._mutate_payload("payload", "generic", 999999)

    assert len(result) <= PayloadGenerator._MAX_BASIC_MUTATION_OUTPUT


def test_explicit_max_mutations_config_is_respected():
    pg = PayloadGenerator(config={"mutation": {"depth": "unlimited"}, "max_mutations": 5})
    pg.limitless_mutator = None

    result = pg._mutate_payload("payload", "generic", 999999)

    assert len(result) <= 5


def test_zero_depth_returns_empty():
    pg = PayloadGenerator(config={})
    pg.limitless_mutator = None

    result = pg._mutate_payload("payload", "generic", 0)

    assert result == []
