import unittest

from siorf.controller.session_manager import SessionManager


class TestSessionCookieDomainScoping(unittest.TestCase):
    """Regression tests: get_cookies(url=...) computed a `domain` variable
    from the URL and then discarded it, always returning every cookie the
    session had ever seen regardless of which host actually set it — a
    real cross-domain cookie leak within a single scan session whenever a
    scan's target involved multiple hosts (redirects, auth subdomains, CDN
    assets)."""

    def setUp(self):
        self.manager = SessionManager()
        self.session = self.manager.create_session(target="https://app.example.com")

    def test_cookies_scoped_to_setting_domain_are_not_returned_for_other_domain(self):
        self.manager.update_cookies(self.session.session_id, {"auth_token": "abc"}, domain="app.example.com")
        self.manager.update_cookies(self.session.session_id, {"cdn_pref": "xyz"}, domain="cdn.example.com")

        app_cookies = self.manager.get_cookies(self.session.session_id, url="https://app.example.com/dashboard")
        cdn_cookies = self.manager.get_cookies(self.session.session_id, url="https://cdn.example.com/asset.js")

        assert app_cookies == {"auth_token": "abc"}
        assert cdn_cookies == {"cdn_pref": "xyz"}
        # Neither leaked into the other.
        assert "cdn_pref" not in app_cookies
        assert "auth_token" not in cdn_cookies

    def test_domain_less_cookies_are_visible_everywhere(self):
        """Cookies recorded with no domain info at all (domain=None) have
        nothing more specific to scope them to, so they remain visible for
        any URL — same as before, just no longer masking domain-scoped
        cookies from unrelated hosts."""
        self.manager.update_cookies(self.session.session_id, {"session_id_cookie": "s1"})  # no domain given
        self.manager.update_cookies(self.session.session_id, {"auth_token": "abc"}, domain="app.example.com")

        other_host_cookies = self.manager.get_cookies(self.session.session_id, url="https://other.example.com/x")

        assert other_host_cookies == {"session_id_cookie": "s1"}
        assert "auth_token" not in other_host_cookies

    def test_no_url_returns_the_flat_all_cookies_view(self):
        self.manager.update_cookies(self.session.session_id, {"a": "1"}, domain="app.example.com")
        self.manager.update_cookies(self.session.session_id, {"b": "2"}, domain="cdn.example.com")

        all_cookies = self.manager.get_cookies(self.session.session_id)

        assert all_cookies == {"a": "1", "b": "2"}

    def test_url_with_port_matches_by_hostname_only(self):
        self.manager.update_cookies(self.session.session_id, {"auth_token": "abc"}, domain="app.example.com")

        cookies = self.manager.get_cookies(self.session.session_id, url="https://app.example.com:8443/x")

        assert cookies == {"auth_token": "abc"}

    def test_unknown_session_returns_empty_dict(self):
        assert self.manager.get_cookies("does-not-exist", url="https://example.com") == {}


if __name__ == "__main__":
    unittest.main()
