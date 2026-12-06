from siorf.scanner_modules import get_scanner_module
from siorf.scanner_modules.engine import ScannerModuleEngine


def _finding_ids(findings):
    return {finding["id"] for finding in findings}


def test_openapi_analysis_flags_phase2_auth_and_identifier_risks():
    engine = ScannerModuleEngine()
    module = get_scanner_module("api-security")
    spec = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test/v1"}],
        "security": [{"BearerAuth": []}],
        "components": {
            "securitySchemes": {
                "ApiKeyQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
            }
        },
        "paths": {
            "/users/{user_id}/roles": {
                "parameters": [{"name": "user_id", "in": "path", "required": True}],
                "patch": {
                    "operationId": "updateUserRoles",
                    "security": [{"BearerAuth": []}],
                    "parameters": [{"name": "role", "in": "query"}],
                },
            },
            "/billing/invoices": {
                "post": {"operationId": "createInvoice", "security": []},
            },
        },
    }

    findings = engine._analyze_openapi_spec(module, "https://fallback.example", spec, "unit-test")
    ids = _finding_ids(findings)

    assert "api-security-undefined_api_security_refs" in ids
    assert "api-security-sensitive_identifier_parameters" in ids
    assert "api-security-unauthenticated_sensitive_operations" in ids
    assert "api-security-weak_api_auth_schemes" in ids

    endpoints = engine._spec_endpoints_for_probing("https://fallback.example", spec)
    assert endpoints[0].url == "https://api.example.test/v1/billing/invoices"


def test_postman_collection_inherits_collection_auth_for_state_changing_requests():
    engine = ScannerModuleEngine()
    module = get_scanner_module("api-security")
    collection = {
        "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
        "item": [
            {"name": "create", "request": {"method": "POST", "url": "https://api.example.test/items"}},
        ],
    }

    findings = engine._analyze_postman_collection(module, "https://api.example.test", collection, "unit-test")
    ids = _finding_ids(findings)

    assert "api-security-postman_auth_profiles" in ids
    assert "api-security-postman_unsafe_methods_without_auth" not in ids


def test_auth_profile_headers_support_bearer_and_api_key_header():
    engine = ScannerModuleEngine()

    assert engine._auth_headers({"auth_profile": {"type": "bearer", "token": "abc"}}) == {
        "Authorization": "Bearer abc"
    }
    assert engine._auth_headers(
        {"auth_profile": {"type": "api_key", "in": "header", "name": "X-API-Key", "value": "secret"}}
    ) == {"X-API-Key": "secret"}
    assert engine._auth_headers({"api_key_header": "X-Test", "api_key_value": "1"}) == {"X-Test": "1"}
