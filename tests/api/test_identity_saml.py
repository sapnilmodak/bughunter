"""SAML service provider against a throwaway identity provider generated in the test.

Needs python3-saml/xmlsec (requirements.txt). Not a substitute for testing with a real IdP.
"""

import base64
import datetime as dt
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("onelogin.saml2.auth", reason="python3-saml is not installed in this environment")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from onelogin.saml2.constants import OneLogin_Saml2_Constants as C
from onelogin.saml2.utils import OneLogin_Saml2_Utils

from siorf.api import dependencies as api_deps
from siorf.api.routers import auth_saml
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import service_for
from siorf.storage.database import Database

SP = "https://anaveshak.example/saml/sp"
ACS = "https://anaveshak.example/api/v1/auth/saml/acs"
IDP = "https://idp.example/metadata"


def _keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")])
    now = dt.datetime.utcnow()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode(),
            cert.public_bytes(serialization.Encoding.PEM).decode())


KEY, CERT = _keypair()
OTHER_KEY, OTHER_CERT = _keypair()


@pytest.fixture
def env(tmp_path, monkeypatch):
    for name, value in {"SIORF_SAML_ENABLED": "true", "SIORF_SAML_SP_ENTITY_ID": SP, "SIORF_SAML_ACS_URL": ACS,
                        "SIORF_SAML_IDP_ENTITY_ID": IDP, "SIORF_SAML_IDP_SSO_URL": "https://idp.example/sso",
                        "SIORF_SAML_IDP_CERT": CERT}.items():
        monkeypatch.setenv(name, value)
    app = FastAPI()
    app.include_router(auth_saml.router)
    holder = {}

    async def setup():
        db = Database(str(tmp_path / "saml.db"))
        await db.connect()
        await db.execute("CREATE TABLE IF NOT EXISTS refresh_tokens (token TEXT PRIMARY KEY, user_id TEXT, expires_at INTEGER, created_at INTEGER)")
        await db.upsert_user({"user_id": "local", "username": "localadmin", "role": "admin", "active": True,
                              "password_hash": "x"})
        holder["db"] = db

    with TestClient(app, base_url="https://anaveshak.example") as client:
        client.portal.call(setup)
        monkeypatch.setattr(api_deps, "_db_instance", holder["db"])
        client.db = holder["db"]
        yield client
        client.portal.call(holder["db"].close)


def _start(client):
    """Begin sign-in; returns the AuthnRequest id (also stored in the browser cookie)."""
    response = client.get("/api/v1/auth/saml/login", follow_redirects=False)
    assert response.status_code == 302, response.text
    assert "SAMLRequest" in parse_qs(urlsplit(response.headers["location"]).query)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=none" in cookie
    return response.cookies["saml_request"]


def _time(offset):
    return (dt.datetime.utcnow() + dt.timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _response(request_id, user="erin", *, key=KEY, cert=CERT, sign=True, audience=SP, destination=ACS,
              recipient=ACS, issuer=IDP, not_before=-60, not_after=300, assertion_id=None, groups=("soc",),
              in_response_to=True, audience_element=True):
    assertion_id = assertion_id or "_a" + uuid.uuid4().hex
    irt = f' InResponseTo="{request_id}"' if in_response_to else ""
    restriction = (f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
                   if audience_element else "")
    values = "".join(f"<saml:AttributeValue>{g}</saml:AttributeValue>" for g in groups)
    assertion = (
        f'<saml:Assertion xmlns:saml="{C.NS_SAML}" ID="{assertion_id}" Version="2.0" IssueInstant="{_time(0)}">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f'<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">{user}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData{irt} NotOnOrAfter="{_time(not_after)}" Recipient="{recipient}"/>'
        f"</saml:SubjectConfirmation></saml:Subject>"
        f'<saml:Conditions NotBefore="{_time(not_before)}" NotOnOrAfter="{_time(not_after)}">{restriction}</saml:Conditions>'
        f'<saml:AuthnStatement AuthnInstant="{_time(0)}" SessionIndex="s1"><saml:AuthnContext>'
        f"<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>"
        f"</saml:AuthnContext></saml:AuthnStatement>"
        f'<saml:AttributeStatement><saml:Attribute Name="groups">{values}</saml:Attribute></saml:AttributeStatement>'
        f"</saml:Assertion>"
    )
    if sign:
        signed = OneLogin_Saml2_Utils.add_sign(assertion, key, cert, sign_algorithm=C.RSA_SHA256,
                                               digest_algorithm=C.SHA256)
        assertion = signed.decode() if isinstance(signed, bytes) else signed
    return (
        f'<samlp:Response xmlns:samlp="{C.NS_SAMLP}" xmlns:saml="{C.NS_SAML}" ID="_r{uuid.uuid4().hex}" '
        f'Version="2.0" IssueInstant="{_time(0)}" Destination="{destination}"{irt}>'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        f"{assertion}</samlp:Response>"
    )


def _post(client, xml):
    return client.post("/api/v1/auth/saml/acs", data={"SAMLResponse": base64.b64encode(xml.encode()).decode()},
                       follow_redirects=False)


def _users(client, name="erin"):
    return client.portal.call(client.db.fetchall, "SELECT * FROM users WHERE username = ?", (name,))


def test_disabled_by_default(env, monkeypatch):
    monkeypatch.delenv("SIORF_SAML_ENABLED")
    assert env.get("/api/v1/auth/saml/status").json()["available"] is False
    assert env.get("/api/v1/auth/saml/login", follow_redirects=False).status_code == 503
    assert _post(env, "<x/>").status_code == 503


def test_valid_signed_response_signs_in_and_maps_the_group(env):
    admin = Actor("root", True, frozenset({"system:admin"}))

    async def mapping():
        await service_for(env.db).set_group_map(admin, "soc", "operator", None, None)

    env.portal.call(mapping)
    response = _post(env, _response(_start(env)))
    assert response.status_code == 303 and response.headers["location"] == "/login?sso=saml"
    assert "access_token=" in response.headers["set-cookie"]
    user = _users(env)[0]
    assert user["role"] == "operator" and "saml_name_id" in user["metadata"]
    assert SP in env.get("/api/v1/auth/saml/metadata").text


@pytest.mark.parametrize("change", [
    {"sign": False},
    {"key": OTHER_KEY, "cert": OTHER_CERT},
    {"audience": "https://someone-else.example"},
    {"audience_element": False},
    {"destination": "https://evil.example/acs"},
    {"destination": ACS + "/extra"},
    {"recipient": "https://evil.example/acs"},
    {"issuer": "https://other-idp.example"},
    {"not_after": -3600, "not_before": -7200},
    {"not_before": 3600, "not_after": 7200},
    {"in_response_to": False},
], ids=lambda c: "+".join(c))
def test_invalid_responses_are_refused(env, change):
    response = _post(env, _response(_start(env), **change))
    assert response.status_code == 401, response.text
    assert "access_token" not in response.headers.get("set-cookie", "") and not _users(env)


def test_tampered_assertion_is_refused(env):
    xml = _response(_start(env)).replace(">erin<", ">mallory<")
    assert _post(env, xml).status_code == 401 and not _users(env, "mallory")


def test_signature_wrapping_with_a_second_assertion_is_refused(env):
    request_id = _start(env)
    forged = _response(request_id, "mallory", sign=False)
    assertion = forged[forged.index("<saml:Assertion"):forged.index("</samlp:Response>")]
    xml = _response(request_id).replace("</samlp:Response>", assertion + "</samlp:Response>")
    assert _post(env, xml).status_code == 401 and not _users(env, "mallory")


def test_response_must_answer_this_browsers_request(env):
    first = _start(env)
    other = _start(env)                      # cookie now names the second request
    assert _post(env, _response(first)).status_code == 401
    env.cookies.clear()                      # unsolicited: no pending request at all
    assert _post(env, _response(other)).status_code == 401


def test_request_and_assertion_are_single_use(env):
    request_id = _start(env)
    xml = _response(request_id, assertion_id="_fixed")
    assert _post(env, xml).status_code == 303
    env.cookies.set("saml_request", request_id)
    assert _post(env, xml).status_code == 401                           # request consumed
    again = _start(env)
    assert _post(env, _response(again, assertion_id="_fixed")).status_code == 401   # assertion id replayed


def test_local_and_disabled_accounts_are_not_signed_in(env):
    assert _post(env, _response(_start(env), "localadmin")).status_code == 401
    assert _post(env, _response(_start(env))).status_code == 303
    env.portal.call(env.db.execute, "UPDATE users SET active = 0 WHERE username = 'erin'")
    assert _post(env, _response(_start(env))).status_code == 401
    assert len(_users(env)) == 1


def test_repeated_attribute_elements_are_merged(env):
    """Keycloak's default role list sends one <Attribute Name="Role"> element per value."""
    admin = Actor("root", True, frozenset({"system:admin"}))

    async def mapping():
        await service_for(env.db).set_group_map(admin, "soc", "operator", None, None)

    env.portal.call(mapping)
    request_id = _start(env)
    xml = _response(request_id, sign=False)
    assertion = xml[xml.index("<saml:Assertion"):xml.index("</samlp:Response>")]
    repeated = "".join(f'<saml:Attribute Name="{name}"><saml:AttributeValue>{value}</saml:AttributeValue></saml:Attribute>'
                       for name, value in (("Role", "a"), ("Role", "b"), ("groups", "other")))
    changed = assertion.replace("</saml:AttributeStatement>", repeated + "</saml:AttributeStatement>")
    signed = OneLogin_Saml2_Utils.add_sign(changed, KEY, CERT, sign_algorithm=C.RSA_SHA256, digest_algorithm=C.SHA256)
    signed = signed.decode() if isinstance(signed, bytes) else signed
    assert _post(env, xml.replace(assertion, signed)).status_code == 303
    assert _users(env)[0]["role"] == "operator"


def test_requests_are_signed_and_logout_enabled_only_with_a_complete_key_pair(env, monkeypatch):
    def location():
        return env.get("/api/v1/auth/saml/login", follow_redirects=False).headers["location"]

    assert "Signature=" not in location()
    assert env.get("/api/v1/auth/saml/status").json()["single_logout"] is False
    monkeypatch.setenv("SIORF_SAML_SP_CERT", OTHER_CERT)
    assert env.get("/api/v1/auth/saml/login", follow_redirects=False).status_code == 503   # half a pair
    monkeypatch.setenv("SIORF_SAML_SP_KEY", OTHER_KEY)
    monkeypatch.setenv("SIORF_SAML_IDP_SLO_URL", "https://idp.example/slo")
    assert "Signature=" in location() and "SigAlg=" in location()
    assert env.get("/api/v1/auth/saml/status").json()["single_logout"] is True
    assert "SingleLogoutService" in env.get("/api/v1/auth/saml/metadata").text
    monkeypatch.delenv("SIORF_SAML_SP_KEY")
    monkeypatch.setenv("SIORF_SAML_SP_KEY_FILE", "/nonexistent/sp.key")                    # never silently unsigned
    assert env.get("/api/v1/auth/saml/login", follow_redirects=False).status_code == 503


@pytest.mark.parametrize("query", [
    "SAMLRequest=abc",
    "SAMLRequest=abc&SigAlg=x&Signature=abc",
    "SAMLRequest=abc&SAMLRequest=def&SigAlg=x&Signature=abc",
    "SAMLRequest=abc&%53AMLResponse=def&SigAlg=x&Signature=abc",
    "SAMLResponse=abc&SigAlg=x&Signature=abc",
    "other=1",
    "",
])
def test_logout_without_a_valid_idp_signature_is_refused(env, monkeypatch, query):
    for name, value in {"SIORF_SAML_SP_CERT": OTHER_CERT, "SIORF_SAML_SP_KEY": OTHER_KEY,
                        "SIORF_SAML_IDP_SLO_URL": "https://idp.example/slo"}.items():
        monkeypatch.setenv(name, value)
    response = env.get(f"/api/v1/auth/saml/sls?{query}", follow_redirects=False)
    assert response.status_code == 400, response.text


def test_required_mfa_policy_applies_to_saml(env):
    admin = Actor("root", True, frozenset({"system:admin"}))

    async def policy():
        await service_for(env.db).set_policy(admin, True, ["mfa"], [], "groups", False)

    env.portal.call(policy)
    assert _post(env, _response(_start(env))).status_code == 401 and not _users(env)
