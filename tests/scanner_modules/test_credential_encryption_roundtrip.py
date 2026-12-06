"""
Tests that a scanner-module config field named like a credential (e.g.
ssh_password, bind_password) gets encrypted before persistence
(siorf/api/routers/scanner_modules.py's _encrypt_sensitive_config) and
decrypted back to plaintext before a live handler ever sees it
(ScannerModuleEngine._decrypt_sensitive_config) - closing the gap where the
top-level scanner_module_runs.config DB column was previously written with
the raw, unencrypted config before engine.run() ever produced its separately
-redacted results.config copy.
"""
from siorf.api.routers.scanner_modules import _encrypt_sensitive_config
from siorf.scanner_modules.engine import ScannerModuleEngine
from siorf.utils.credential_crypto import looks_encrypted


def test_encrypt_sensitive_config_encrypts_password_and_token_fields():
    config = {"ssh_password": "hunter2", "bind_password": "s3cret", "api_token": "tok123", "target_host": "10.0.1.1"}

    encrypted = _encrypt_sensitive_config(config)

    assert looks_encrypted(encrypted["ssh_password"])
    assert looks_encrypted(encrypted["bind_password"])
    assert looks_encrypted(encrypted["api_token"])
    assert encrypted["target_host"] == "10.0.1.1"  # non-sensitive field untouched


def test_encrypt_sensitive_config_leaves_non_string_values_untouched():
    config = {"ports": [22, 445], "ssh_password": "hunter2"}

    encrypted = _encrypt_sensitive_config(config)

    assert encrypted["ports"] == [22, 445]
    assert looks_encrypted(encrypted["ssh_password"])


def test_engine_decrypts_what_router_encrypted():
    engine = ScannerModuleEngine()
    original = {"ssh_password": "hunter2", "target_host": "10.0.1.1"}

    encrypted = _encrypt_sensitive_config(original)
    decrypted = engine._decrypt_sensitive_config(encrypted)

    assert decrypted["ssh_password"] == "hunter2"
    assert decrypted["target_host"] == "10.0.1.1"


def test_engine_decrypt_tolerates_plaintext_for_direct_callers():
    """Direct ScannerModuleEngine().run() callers (tests, scripts) that never
    went through the router's encryption step must still work unchanged."""
    engine = ScannerModuleEngine()

    decrypted = engine._decrypt_sensitive_config({"ssh_password": "already-plaintext"})

    assert decrypted["ssh_password"] == "already-plaintext"


def test_redact_and_decrypt_use_the_same_sensitive_key_markers():
    """Regression guard: if the router's encryption markers and the engine's
    redaction/decryption markers ever drift apart, a field could be
    persisted encrypted but never get decrypted before use (or vice versa)."""
    from siorf.api.routers.scanner_modules import _SENSITIVE_CONFIG_KEY_MARKERS as router_markers

    engine = ScannerModuleEngine()
    assert set(router_markers) == set(engine._SENSITIVE_CONFIG_KEY_MARKERS)
