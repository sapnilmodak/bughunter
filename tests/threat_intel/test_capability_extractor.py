"""Capability-tag extraction from SaaS intake profiles."""

import unittest

from siorf.threat_intel.capability_extractor import extract_capability_tags, extract_context_tags


class TestExtractCapabilityTags(unittest.TestCase):
    def test_tech_stack_values_are_normalized_and_aliased(self):
        intake = {
            "tech_stack": {
                "cloud_providers": ["Amazon Web Services", "GCP"],
                "deployment_models": ["K8s"],
            }
        }
        tags = extract_capability_tags(intake)
        self.assertIn("aws", tags)
        self.assertIn("gcp", tags)
        self.assertIn("kubernetes", tags)

    def test_only_true_auth_method_booleans_become_tags(self):
        intake = {"auth_methods": {"oauth2": True, "mfa": False, "notes": "oauth2 rollout"}}
        tags = extract_capability_tags(intake)
        self.assertIn("oauth2", tags)
        self.assertNotIn("mfa", tags)
        self.assertNotIn("notes", tags)

    def test_third_party_integrations_contribute_type_and_auth_type(self):
        intake = {"third_party_integrations": [{"name": "Stripe", "type": "Payment", "auth_type": "OAuth2"}]}
        tags = extract_capability_tags(intake)
        self.assertIn("payment", tags)
        self.assertIn("oauth2", tags)

    def test_tenants_and_api_endpoints_add_baseline_tags(self):
        intake = {"tenants": [{"name": "acme"}], "api_endpoints": ["/v1/users"]}
        tags = extract_capability_tags(intake)
        self.assertIn("tenant", tags)
        self.assertIn("api", tags)
        self.assertIn("public_api", tags)

    def test_dfd_node_kinds_are_included_when_dfd_is_provided(self):
        dfd = {"nodes": [{"kind": "message_queue"}, {"kind": ""}]}
        tags = extract_capability_tags({}, dfd=dfd)
        self.assertIn("message_queue", tags)

    def test_handles_missing_sections_gracefully(self):
        self.assertEqual(extract_capability_tags({}), set())


class TestExtractContextTags(unittest.TestCase):
    def test_includes_threat_boundary_and_asset(self):
        threat = {"boundary": "Auth Boundary", "asset": "identity/session"}
        tags = extract_context_tags(threat, {"nodes": []})
        self.assertIn("auth_boundary", tags)
        self.assertIn("identity/session", tags)

    def test_includes_only_public_edge_identity_zone_nodes(self):
        threat = {"boundary": "x", "asset": "y"}
        dfd = {"nodes": [{"zone": "public"}, {"zone": "internal"}, {"zone": "identity"}]}
        tags = extract_context_tags(threat, dfd)
        self.assertIn("public", tags)
        self.assertIn("identity", tags)
        self.assertNotIn("internal", tags)


if __name__ == "__main__":
    unittest.main()
