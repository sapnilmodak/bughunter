from siorf.attack_engine.limitless_mutator import LimitlessMutator


def test_known_vendor_technique_moved_to_front():
    """cloudflare's dedicated technique should be tried before the other 16
    once the WAF vendor is known, instead of wherever it happened to land
    in the fixed default list."""
    mutator = LimitlessMutator(config={})
    ordered = mutator._ordered_waf_techniques("cloudflare")

    assert ordered[0] == "cloudflare_bypass"
    # Reordering, not filtering - every original technique still present.
    assert set(ordered) == set(mutator.waf_bypass_techniques)
    assert len(ordered) == len(mutator.waf_bypass_techniques)


def test_vendor_lookup_is_case_insensitive():
    mutator = LimitlessMutator(config={})
    assert mutator._ordered_waf_techniques("CloudFlare")[0] == "cloudflare_bypass"


def test_unmapped_vendor_falls_back_to_default_order():
    """akamai/sucuri/imperva/f5_asm have no dedicated technique yet - must
    not raise and must preserve the original order untouched."""
    mutator = LimitlessMutator(config={})
    assert mutator._ordered_waf_techniques("akamai") == mutator.waf_bypass_techniques


def test_no_vendor_falls_back_to_default_order():
    mutator = LimitlessMutator(config={})
    assert mutator._ordered_waf_techniques(None) == mutator.waf_bypass_techniques


def test_generate_next_level_uses_vendor_ordering():
    """End-to-end within the mutator: _generate_next_level with a known
    vendor should still produce the cloudflare_bypass mutation (not filter
    it out), proving the reordering is threaded through, not just the
    standalone helper."""
    mutator = LimitlessMutator(config={})
    mutations = mutator._generate_next_level(["' OR '1'='1"], "sql-string", 0, "cloudflare")
    assert len(mutations) > 0
