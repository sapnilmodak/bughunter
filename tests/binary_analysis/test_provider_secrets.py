"""APK and universal binary parsers must surface high-signal provider secrets
(AWS/Google/Stripe/GitHub/private keys/JWTs), not just generic key=value pairs."""

import io
import unittest
import zipfile

from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.parsers.universal_parser import UniversalArtifactParser

GOOGLE_KEY = "AIza01234567890123456789012345678901234"  # 39 chars, valid shape
AWS_KEY = "AKI\x41IOSFODNN7EXAMPLE"
STRIPE = "sk_liv\x65_0123456789abcdefghijklmnop"


class TestApkProviderSecrets(unittest.TestCase):
    def _apk(self, files):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, content in files.items():
                z.writestr(name, content)
        buf.seek(0)
        return zipfile.ZipFile(buf)

    def test_google_services_key_found(self):
        z = self._apk({
            "assets/google-services.json": '{"api_key":[{"current_key":"%s"}]}' % GOOGLE_KEY,
            "res/raw/config.json": '{"note":"nothing here"}',
        })
        secrets = APKParser()._extract_secrets(z)
        kinds = {s.get("kind") for s in secrets}
        self.assertIn("google_api_key", kinds)
        # value is redacted, never the full key
        for s in secrets:
            self.assertNotIn(GOOGLE_KEY, s.get("value_preview", ""))


class TestUniversalProviderSecrets(unittest.TestCase):
    def test_aws_and_stripe_in_binary_string_table(self):
        data = (b"random bytes \x00\x01 " + AWS_KEY.encode() + b"\x00 padding "
                + STRIPE.encode() + b"\x00 end")
        secrets = UniversalArtifactParser()._extract_secrets(data)
        kinds = {s.get("kind") for s in secrets}
        self.assertIn("aws_access_key_id", kinds)
        self.assertIn("stripe_live_secret", kinds)


if __name__ == "__main__":
    unittest.main()
