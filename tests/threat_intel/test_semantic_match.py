"""Local embedding-based semantic matching (semantic_match.py).

Includes both a graceful-degradation unit test (no model, forced failure)
and a real-model smoke test that only runs when fastembed + a cached/
downloadable model are actually available - it's skipped rather than
failed in an offline/CI environment with no model access.
"""

import unittest

from siorf.threat_intel.semantic_match import SemanticMatcher, _cosine


class TestGracefulDegradation(unittest.TestCase):
    def test_available_is_false_when_model_fails_to_load(self):
        matcher = SemanticMatcher(model_name="not-a-real-model-name")
        self.assertFalse(matcher.available)

    def test_rank_returns_empty_when_model_unavailable(self):
        matcher = SemanticMatcher(model_name="not-a-real-model-name")
        matcher.index_techniques([{"technique_id": "T1078", "name": "Valid Accounts", "description": "x"}])
        scores = matcher.rank("some threat scenario text", ["T1078"])
        self.assertEqual(scores, {})

    def test_index_techniques_is_a_safe_noop_when_unavailable(self):
        matcher = SemanticMatcher(model_name="not-a-real-model-name")
        matcher.index_techniques([{"technique_id": "T1078", "name": "Valid Accounts", "description": "x"}])
        self.assertEqual(matcher._technique_vectors, {})

    def test_rank_returns_empty_for_blank_query(self):
        matcher = SemanticMatcher()
        self.assertEqual(matcher.rank("   ", ["T1078"]), {})


class TestCosine(unittest.TestCase):
    def test_identical_vectors_have_similarity_one(self):
        self.assertAlmostEqual(_cosine([1.0, 0.0], [1.0, 0.0]), 1.0)

    def test_orthogonal_vectors_have_similarity_zero(self):
        self.assertAlmostEqual(_cosine([1.0, 0.0], [0.0, 1.0]), 0.0)

    def test_zero_vector_returns_zero_not_a_division_error(self):
        self.assertEqual(_cosine([0.0, 0.0], [1.0, 1.0]), 0.0)


@unittest.skipUnless(SemanticMatcher().available, "fastembed model not installed/downloadable in this environment")
class TestRealEmbeddingRanking(unittest.TestCase):
    def test_semantically_related_technique_ranks_above_unrelated_one(self):
        matcher = SemanticMatcher()
        techniques = [
            {"technique_id": "T1078", "name": "Valid Accounts", "description": "Adversary uses stolen credentials or tokens to gain unauthorized account access."},
            {"technique_id": "T1499", "name": "Endpoint Denial of Service", "description": "Adversary floods a service with traffic to exhaust its resources and deny availability."},
        ]
        matcher.index_techniques(techniques)
        scores = matcher.rank("Attacker steals a session cookie and impersonates the victim's account.", ["T1078", "T1499"])
        self.assertGreater(scores["T1078"], scores["T1499"])


if __name__ == "__main__":
    unittest.main()
