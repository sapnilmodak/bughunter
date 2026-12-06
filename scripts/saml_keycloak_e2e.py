"""End-to-end test of the SAML service provider against a real Keycloak server.

Runs inside a disposable container that has requirements.txt installed (python3-saml,
xmlsec). It starts the platform API itself, configures a Keycloak realm through the
admin REST API and signs users in the way a browser would. Nothing here is a mock of
the identity provider. Use only against throwaway Keycloak and PostgreSQL containers:
it creates and deletes the realm "audit" and writes users and policies to the database.

Layout (one private Docker network; the names must contain a dot so cookies behave):

    <keycloak>  alias idp.audit2idp.test, https on 8443
    <postgres>  migrated with `alembic upgrade head`
    <this>      alias sp.audit2sp.test, the repository's siorf/ mounted on /app/siorf

Certificates directory (--certs): tls.crt/tls.key (both host names), sp.crt/sp.key
(SP signing and decryption), other.crt/other.key (a key nobody trusts).

Environment: DATABASE_TYPE, DATABASE_URL, JWT_SECRET_KEY, CORS_ORIGINS (as for the API),
KC_BOOTSTRAP_ADMIN_USERNAME / KC_BOOTSTRAP_ADMIN_PASSWORD (as given to Keycloak).

    python scripts/saml_keycloak_e2e.py --certs /certs [--only login,slo] [--skip-expiry]
"""

import argparse
import asyncio
import base64
import datetime as dt
import html
import json
import os
import re
import secrets
import subprocess
import sys
import time
import traceback
import uuid
import zlib
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

import httpx

IDP = "https://idp.audit2idp.test:8443"
REALM = "audit"
SP_HOST = "https://sp.audit2sp.test"
SP = f"{SP_HOST}:8000"
ACS = f"{SP}/api/v1/auth/saml/acs"
SLS = f"{SP}/api/v1/auth/saml/sls"
ENTITY_ID = f"{SP}/saml/sp"
USER_PASSWORD = secrets.token_urlsafe(18)
API = "/api/v1/auth"

args = None
state = {}
results = []
servers = {}


def b64cert(path):
    return "".join(line for line in open(path).read().splitlines() if "-----" not in line)


# ---------------------------------------------------------------- platform API processes

def sp_env(**overrides):
    certs = args.certs
    env = dict(os.environ)
    env.update({
        "SIORF_SAML_ENABLED": "true",
        "SIORF_SAML_SP_ENTITY_ID": ENTITY_ID,
        "SIORF_SAML_ACS_URL": ACS,
        "SIORF_SAML_IDP_ENTITY_ID": f"{IDP}/realms/{REALM}",
        "SIORF_SAML_IDP_SSO_URL": f"{IDP}/realms/{REALM}/protocol/saml",
        "SIORF_SAML_IDP_SLO_URL": f"{IDP}/realms/{REALM}/protocol/saml",
        "SIORF_SAML_IDP_CERT": state.get("idp_cert", "placeholder-until-configured"),
        "SIORF_SAML_SP_CERT_FILE": f"{certs}/sp.crt",
        "SIORF_SAML_SP_KEY_FILE": f"{certs}/sp.key",
    })
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def start_sp(port=8000, **overrides):
    stop_sp(port)
    log = open(f"/tmp/sp-{port}.log", "ab")
    servers[port] = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "siorf.api.server:create_app", "--factory", "--host", "0.0.0.0",
         "--port", str(port), "--ssl-keyfile", f"{args.certs}/tls.key", "--ssl-certfile", f"{args.certs}/tls.crt"],
        cwd="/app", env=sp_env(**overrides), stdout=log, stderr=log)
    for _ in range(180):
        if servers[port].poll() is not None:
            break
        try:
            if httpx.get(f"{SP_HOST}:{port}{API}/saml/status", verify=False, timeout=3).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    print(open(f"/tmp/sp-{port}.log", errors="replace").read()[-4000:])
    raise RuntimeError(f"API on port {port} did not start")


def stop_sp(port):
    process = servers.pop(port, None)
    if process:
        process.terminate()
        try:
            process.wait(20)
        except subprocess.TimeoutExpired:
            process.kill()


def refusal_reason(port=8000):
    found = re.findall(r"SAML [\w -]*refused: ([^\n]*)", open(f"/tmp/sp-{port}.log", errors="replace").read())
    return found[-1][:200] if found else ""


# ---------------------------------------------------------------- database

def db_run(coroutine_factory):
    async def inner():
        from siorf.storage.postgres import PostgreSQLDatabase
        db = PostgreSQLDatabase(os.environ["DATABASE_URL"])
        await db.connect()
        try:
            return await coroutine_factory(db)
        finally:
            await db.close()
    return asyncio.run(inner())


def user_row(name):
    row = db_run(lambda db: db.fetchone("SELECT * FROM users WHERE username = ?", (name,)))
    if row:
        md = row.get("metadata")
        row["metadata"] = json.loads(md) if isinstance(md, str) and md else (md or {})
    return row


def sql(statement, params=()):
    db_run(lambda db: db.execute(statement, params))


def workspace_ids(user_id):
    rows = db_run(lambda db: db.fetchall("SELECT workspace_id FROM workspace_members WHERE user_id = ?", (user_id,)))
    return sorted(r["workspace_id"] for r in rows)


def governance(call):
    async def run(db):
        from siorf.campaigns.governance import Actor
        from siorf.campaigns.service import service_for
        return await call(service_for(db), Actor("e2e-admin", True, frozenset({"system:admin"})))
    return db_run(run)


# ---------------------------------------------------------------- Keycloak administration

class Keycloak:
    def __init__(self):
        self.http = httpx.Client(verify=False, timeout=30)
        for _ in range(180):
            try:
                if self.http.get(f"{IDP}/realms/master").status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(1)
        raise RuntimeError("Keycloak did not start")

    def call(self, method, path, expect=(200, 201, 204), **kwargs):
        token = self.http.post(f"{IDP}/realms/master/protocol/openid-connect/token", data={
            "client_id": "admin-cli", "grant_type": "password",
            "username": os.environ["KC_BOOTSTRAP_ADMIN_USERNAME"],
            "password": os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"]}).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}", **kwargs.pop("headers", {})}
        response = self.http.request(method, f"{IDP}/admin{path}", headers=headers, **kwargs)
        if response.status_code not in expect:
            raise RuntimeError(f"Keycloak {method} {path}: {response.status_code} {response.text[:300]}")
        return response

    def provision(self):
        self.call("DELETE", f"/realms/{REALM}", expect=(204, 404))
        self.call("POST", "/realms", json={"realm": REALM, "enabled": True, "sslRequired": "external"})
        groups = {}
        for name in ("soc", "auditors", "platform-admins"):
            location = self.call("POST", f"/realms/{REALM}/groups", json={"name": name}).headers["location"]
            groups[name] = location.rsplit("/", 1)[-1]
        self.groups, self.users = groups, {}
        for name, member_of in {"erin": ["soc", "auditors"], "frank": [], "localadmin": [], "mallory": []}.items():
            location = self.call("POST", f"/realms/{REALM}/users", json={
                "username": name, "enabled": True, "email": f"{name}@example.test", "emailVerified": True,
                "firstName": name, "lastName": "Test",
                "credentials": [{"type": "password", "value": USER_PASSWORD, "temporary": False}]}).headers["location"]
            self.users[name] = location.rsplit("/", 1)[-1]
            for group in member_of:
                self.call("PUT", f"/realms/{REALM}/users/{self.users[name]}/groups/{groups[group]}")
        descriptor = self.http.get(f"{IDP}/realms/{REALM}/protocol/saml/descriptor").text
        state["idp_cert"] = re.search(r"X509Certificate>([^<]+)<", descriptor).group(1).strip()

    def create_client(self, sp_metadata):
        """Import the SP metadata the platform publishes, then apply the documented settings."""
        client = self.call("POST", f"/realms/{REALM}/client-description-converter", content=sp_metadata,
                           headers={"Content-Type": "text/plain"}).json()
        state["imported_client"] = client
        client.setdefault("attributes", {})
        self.client_id = self.call("POST", f"/realms/{REALM}/clients", json=client).headers["location"].rsplit("/", 1)[-1]
        self.call("POST", f"/realms/{REALM}/clients/{self.client_id}/protocol-mappers/models", json={
            "name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper",
            "config": {"attribute.name": "groups", "attribute.nameformat": "Basic", "full.path": "false",
                       "single": "false"}})
        self.baseline()

    def baseline(self, **attributes):
        """The documented client settings, with per-test overrides."""
        client = self.call("GET", f"/realms/{REALM}/clients/{self.client_id}").json()
        client["frontchannelLogout"] = True
        client["fullScopeAllowed"] = True
        client["redirectUris"] = [ACS, SLS]
        client["attributes"].update({
            "saml.assertion.signature": "true", "saml.server.signature": "true",
            "saml.signature.algorithm": "RSA_SHA256", "saml.client.signature": "true",
            "saml.signing.certificate": b64cert(f"{args.certs}/sp.crt"),
            "saml.encrypt": "false", "saml.force.post.binding": "false", "saml_force_name_id_format": "false",
            "saml_name_id_format": "username", "saml.assertion.lifespan": "300",
            "saml_assertion_consumer_url_post": ACS, "saml_single_logout_service_url_redirect": SLS,
            "saml.encryption.algorithm": "", "saml.encryption.keyAlgorithm": "", "saml.encryption.digestMethod": "",
            "saml.encryption.maskGenerationFunction": "",
        })
        client["attributes"].update(attributes)
        self.call("PUT", f"/realms/{REALM}/clients/{self.client_id}", json=client)

    def logout_everyone(self):
        self.call("POST", f"/realms/{REALM}/logout-all", expect=(200, 204))

    def sessions(self, user):
        return self.call("GET", f"/realms/{REALM}/users/{self.users[user]}/sessions").json()


# ---------------------------------------------------------------- a minimal browser

def browser():
    return httpx.Client(verify=False, timeout=60, follow_redirects=False)


def form_of(page):
    action = re.search(r'<form[^>]*?action="([^"]+)"', page, re.I | re.S)
    if not action:
        return None, {}
    fields = {}
    for tag in re.findall(r"<input[^>]*>", page, re.I | re.S):
        name = re.search(r'\bname="([^"]*)"', tag, re.I)
        value = re.search(r'\bvalue="([^"]*)"', tag, re.I)
        if name:
            fields[html.unescape(name.group(1))] = html.unescape(value.group(1)) if value else ""
    return html.unescape(action.group(1)), fields


def begin(client, port=8000):
    response = client.get(f"{SP_HOST}:{port}{API}/saml/login")
    assert response.status_code == 302, f"login start: {response.status_code} {response.text[:200]}"
    return response.headers["location"]


def idp_answer(client, url, user="erin"):
    """Walk the IdP pages from ``url`` until it hands back a SAMLResponse form."""
    response = client.get(url)
    for _ in range(8):
        if response.status_code in (302, 303):
            response = client.get(urljoin(str(response.url), response.headers["location"]))
            continue
        action, fields = form_of(response.text)
        if "SAMLResponse" in fields:
            return fields["SAMLResponse"]
        text = re.sub(r"<[^>]+>|\s+", " ", response.text)[-300:]
        assert response.status_code == 200 and action, f"IdP stopped with {response.status_code}: {text}"
        response = client.post(urljoin(str(response.url), action),
                               data={**fields, "username": user, "password": USER_PASSWORD})
    raise AssertionError("IdP flow did not finish")


def post_acs(client, saml_response, port=8000):
    return client.post(f"{SP_HOST}:{port}{API}/saml/acs", data={"SAMLResponse": saml_response},
                       headers={"Origin": IDP})


def sign_in(user="erin", client=None, port=8000):
    client = client or browser()
    saml_response = idp_answer(client, begin(client, port), user)
    return client, saml_response, post_acs(client, saml_response, port)


def signed_in(response):
    return response.status_code == 303 and "access_token=" in response.headers.get("set-cookie", "")


def expect_refused(response, reason_contains="", port=8000):
    assert response.status_code == 401 and not signed_in(response), f"accepted: {response.status_code}"
    reason = refusal_reason(port)
    assert reason_contains.lower() in reason.lower(), f"refused for another reason: {reason!r}"
    return reason


def me(client):
    return client.get(f"{SP}{API}/me")


def xml_of(saml_response):
    return base64.b64decode(saml_response).decode()


def encode(xml):
    return base64.b64encode(xml.encode()).decode()


def strip_signatures(xml, which="all"):
    pattern = r"<(?:\w+:)?Signature[ >].*?</(?:\w+:)?Signature>"
    return re.sub(pattern, "", xml, flags=re.S) if which == "all" else re.sub(pattern, "", xml, count=1, flags=re.S)


def reset_users():
    sql("DELETE FROM users WHERE username IN ('erin', 'frank', 'mallory')")


# ---------------------------------------------------------------- tests

def check(name):
    def wrap(function):
        results.append([name, function, None, ""])
        return function
    return wrap


@check("metadata: Keycloak imports the published SP metadata")
def t_metadata(kc):
    imported = state["imported_client"]
    assert imported["clientId"] == ENTITY_ID and imported["protocol"] == "saml", imported.get("clientId")
    attributes = imported.get("attributes", {})
    assert ACS in json.dumps(imported), "ACS URL not imported"
    assert attributes.get("saml_single_logout_service_url_redirect") == SLS, "SLO URL not in metadata"
    assert attributes.get("saml.signing.certificate"), "signing certificate not in metadata"
    return f"entity id, ACS, SLO and certificate imported (client signature: {attributes.get('saml.client.signature')})"


@check("login: SP-initiated, signed request, signed assertion, JIT viewer account")
def t_login(kc):
    reset_users()
    client = browser()
    url = begin(client)
    query = parse_qs(urlsplit(url).query)
    assert "Signature" in query and query["SigAlg"][0].endswith("rsa-sha256"), "AuthnRequest is not signed"
    saml_response = idp_answer(client, url)
    xml = xml_of(saml_response)
    assert xml.count("SignatureValue>") >= 4, "expected signed response and assertion"
    response = post_acs(client, saml_response)
    assert signed_in(response), f"{response.status_code} {refusal_reason()}"
    who = me(client)
    assert who.status_code == 200, who.text
    row = user_row("erin")
    assert row["role"] == "viewer" and row["metadata"]["auth_provider"] == "saml"
    assert row["metadata"].get("saml_name_id") == "erin"
    names = re.findall(r'<saml:Attribute [^>]*?Name="([^"]+)"', xml)
    state["attribute_names"] = names
    return f"attributes sent by Keycloak: {sorted(set(names))}, repeated names: {len(names) != len(set(names))}"


@check("signed request: Keycloak refuses an unsigned or altered AuthnRequest")
def t_request_signature(kc):
    client = browser()
    url = begin(client)
    parts = urlsplit(url)
    pairs = [p for p in parts.query.split("&") if not p.startswith(("Signature=", "SigAlg="))]
    unsigned = client.get(parts._replace(query="&".join(pairs)).geturl())
    assert unsigned.status_code == 400, f"unsigned accepted: {unsigned.status_code}"
    altered = browser().get(url.replace("RelayState=", "RelayState=x"))
    assert altered.status_code == 400, f"altered accepted: {altered.status_code}"


@check("signed request: wrong SP key is refused by Keycloak")
def t_request_wrong_key(kc):
    start_sp(8001, SIORF_SAML_SP_CERT_FILE=f"{args.certs}/other.crt", SIORF_SAML_SP_KEY_FILE=f"{args.certs}/other.key")
    try:
        client = browser()
        response = client.get(begin(client, 8001))
        assert response.status_code == 400, f"{response.status_code}"
    finally:
        stop_sp(8001)


@check("groups: mapped role and workspace membership applied, removed with the group")
def t_groups(kc):
    reset_users()
    workspace = f"ws-e2e-{uuid.uuid4().hex[:8]}"
    sql("INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, 'e2e', ?)",
        (workspace, workspace, time.time()))
    governance(lambda s, a: s.set_group_map(a, "soc", "operator", workspace, "analyst"))
    governance(lambda s, a: s.set_group_map(a, "auditors", "auditor", None, None))
    try:
        client, _, response = sign_in()
        assert signed_in(response), refusal_reason()
        row = user_row("erin")
        assert row["role"] == "operator", f"role {row['role']}"
        assert me(client).status_code == 200, "session issued with the role change must stay valid"
        assert workspace_ids(row["user_id"]) == [workspace], f"workspace membership: {workspace_ids(row['user_id'])}"
        kc.call("DELETE", f"/realms/{REALM}/users/{kc.users['erin']}/groups/{kc.groups['soc']}")
        kc.logout_everyone()
        _, _, response = sign_in()
        assert signed_in(response), refusal_reason()
        row = user_row("erin")
        assert row["role"] == "auditor", f"role after removal {row['role']}"
        assert workspace_ids(row["user_id"]) == [], "membership kept after the group was removed"
        assert me(client).status_code == 401, "old session survived the role change"
        return "soc+auditors -> operator + workspace; without soc -> auditor, membership removed, old session revoked"
    finally:
        kc.call("PUT", f"/realms/{REALM}/users/{kc.users['erin']}/groups/{kc.groups['soc']}")
        governance(lambda s, a: s.delete_group_map(a, "soc"))
        governance(lambda s, a: s.delete_group_map(a, "auditors"))


@check("groups: an admin mapping is ignored unless the policy allows it")
def t_admin_mapping(kc):
    reset_users()
    governance(lambda s, a: s.set_policy(a, False, None, [], "groups", True))
    governance(lambda s, a: s.set_group_map(a, "platform-admins", "admin", None, None))
    governance(lambda s, a: s.set_policy(a, False, None, [], "groups", False))
    kc.call("PUT", f"/realms/{REALM}/users/{kc.users['frank']}/groups/{kc.groups['platform-admins']}")
    try:
        _, _, response = sign_in("frank")
        assert signed_in(response), refusal_reason()
        assert user_row("frank")["role"] == "viewer", user_row("frank")["role"]
    finally:
        governance(lambda s, a: s.delete_group_map(a, "platform-admins"))


@check("jit: disabled provisioning refuses unknown users")
def t_jit_off(kc):
    reset_users()
    start_sp(8001, SIORF_SAML_JIT_PROVISION="false")
    try:
        _, _, response = sign_in(port=8001)
        expect_refused(response, "no account", 8001)
        assert user_row("erin") is None
    finally:
        stop_sp(8001)


@check("accounts: local account with the same name and disabled account are refused")
def t_accounts(kc):
    reset_users()
    sql("DELETE FROM users WHERE username = 'localadmin'")
    sql("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) "
        "VALUES ('local-e2e', 'localadmin', 'x', 'admin', 1, '{}', ?, ?)", (time.time(), time.time()))
    try:
        _, _, response = sign_in("localadmin")
        expect_refused(response, "not linked")
        _, _, response = sign_in()
        assert signed_in(response), refusal_reason()
        sql("UPDATE users SET active = 0 WHERE username = 'erin'")
        _, _, response = sign_in()
        expect_refused(response, "disabled")
    finally:
        sql("DELETE FROM users WHERE user_id = 'local-e2e'")
        reset_users()


@check("mfa policy: Keycloak's asserted AuthnContext must be accepted by the policy")
def t_mfa(kc):
    reset_users()
    governance(lambda s, a: s.set_policy(a, True, [], ["urn:example:mfa"], "groups", False))
    try:
        _, saml_response, response = sign_in()
        expect_refused(response, "MFA required")
        context = re.search(r"AuthnContextClassRef>([^<]+)<", xml_of(saml_response)).group(1)
        return f"refused; Keycloak asserted {context}"
    finally:
        governance(lambda s, a: s.set_policy(a, False, None, [], "groups", False))


@check("negative: tampered assertion")
def t_tampered(kc):
    reset_users()
    client = browser()
    xml = xml_of(idp_answer(client, begin(client)))
    changed = re.sub(r"(<saml:NameID[^>]*>)erin<", r"\1mallory<", xml)
    assert changed != xml
    return expect_refused(post_acs(client, encode(changed)), "signature") and (None if not user_row("mallory") else 1 / 0)


@check("negative: all signatures stripped, and assertion signature stripped")
def t_stripped(kc):
    client = browser()
    xml = xml_of(idp_answer(client, begin(client)))
    expect_refused(post_acs(client, encode(strip_signatures(xml))), "sign")
    client = browser()
    xml = xml_of(idp_answer(client, begin(client)))
    head, tail = xml.split("<saml:Assertion", 1)
    expect_refused(post_acs(client, encode(head + "<saml:Assertion" + strip_signatures(tail))))


@check("negative: Keycloak signs nothing / only the response / only the assertion")
def t_idp_signing(kc):
    seen = []
    try:
        for assertion, document, ok in (("false", "false", False), ("false", "true", False), ("true", "false", True)):
            kc.baseline(**{"saml.assertion.signature": assertion, "saml.server.signature": document})
            kc.logout_everyone()
            _, _, response = sign_in()
            assert signed_in(response) is ok, f"assertion={assertion} document={document}: {response.status_code}"
            seen.append(f"assertion={assertion},document={document}->{'accepted' if ok else 'refused'}")
        return "; ".join(seen)
    finally:
        kc.baseline()


@check("negative: SHA-1 signatures from the IdP are refused")
def t_sha1(kc):
    try:
        kc.baseline(**{"saml.signature.algorithm": "RSA_SHA1"})
        _, _, response = sign_in()
        return expect_refused(response, "deprecated")
    finally:
        kc.baseline()


@check("negative: signature wrapping with a forged second assertion")
def t_wrapping(kc):
    client = browser()
    xml = xml_of(idp_answer(client, begin(client)))
    assertion = re.search(r"<saml:Assertion[ >].*</saml:Assertion>", xml, re.S).group(0)
    forged = strip_signatures(assertion).replace(">erin<", ">mallory<")
    forged = re.sub(r'ID="[^"]+"', f'ID="ID_{uuid.uuid4()}"', forged, count=1)
    wrapped = xml.replace(assertion, forged + assertion)
    expect_refused(post_acs(client, encode(wrapped)))
    assert not user_row("mallory")


@check("negative: replay of a used response (same and new browser request)")
def t_replay(kc):
    reset_users()
    client = browser()
    url = begin(client)
    request_cookie = client.cookies.get("saml_request")
    saml_response = idp_answer(client, url)
    assert signed_in(post_acs(client, saml_response)), refusal_reason()
    thief = browser()
    thief.cookies.set("saml_request", request_cookie, domain="sp.audit2sp.test", path="/")
    expect_refused(post_acs(thief, saml_response), "no sign-in request")
    thief = browser()
    begin(thief)
    expect_refused(post_acs(thief, saml_response))
    expect_refused(post_acs(browser(), saml_response), "no sign-in request")


@check("negative: wrong audience (genuine assertion, SP with another entity id)")
def t_audience(kc):
    start_sp(8001, SIORF_SAML_SP_ENTITY_ID="https://another.example/sp")
    try:
        client = browser()
        saml_response = idp_answer(client, begin(client))
        return expect_refused(post_acs(client, saml_response, 8001), "audience", 8001)
    finally:
        stop_sp(8001)


@check("negative: wrong IdP certificate, wrong IdP entity id, wrong ACS URL")
def t_wrong_trust(kc):
    for override, word in (({"SIORF_SAML_IDP_CERT": b64cert(f"{args.certs}/other.crt")}, "signature"),
                           ({"SIORF_SAML_IDP_ENTITY_ID": "https://other-idp.example"}, "issuer"),
                           ({"SIORF_SAML_ACS_URL": f"{SP_HOST}:8001{API}/saml/acs"}, "")):
        start_sp(8001, **override)
        try:
            client = browser()
            saml_response = idp_answer(client, begin(client))
            expect_refused(post_acs(client, saml_response, 8001), word, 8001)
        finally:
            stop_sp(8001)


OAEP_MGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"


CIPHERS = {"aes256-gcm": "http://www.w3.org/2009/xmlenc11#aes256-gcm",
           "aes256-cbc": "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
           "aes128-cbc": "http://www.w3.org/2001/04/xmlenc#aes128-cbc"}


def encrypted_client(cipher="aes256-gcm", **extra):
    """Keycloak settings for encrypted assertions that this service provider accepts."""
    return {"saml.encrypt": "true", "saml.encryption.certificate": b64cert(f"{args.certs}/sp.crt"),
            "saml.encryption.algorithm": CIPHERS[cipher], "saml.encryption.keyAlgorithm": OAEP_MGF1P,
            "saml.encryption.digestMethod": "http://www.w3.org/2000/09/xmldsig#sha1", **extra}


def algorithms_of(xml):
    return re.findall(r'EncryptionMethod [^>]*Algorithm="[^"]*[#/]([^"#/]+)"', xml)


@check("encryption: AES-256-GCM, AES-256-CBC and AES-128-CBC with rsa-oaep-mgf1p accepted")
def t_encrypted(kc):
    seen = []
    try:
        for cipher in CIPHERS:
            reset_users()
            kc.baseline(**encrypted_client(cipher))
            kc.logout_everyone()
            _, saml_response, response = sign_in()
            xml = xml_of(saml_response)
            assert "EncryptedAssertion" in xml and ">erin<" not in xml
            assert cipher in algorithms_of(xml) and "rsa-oaep-mgf1p" in algorithms_of(xml), algorithms_of(xml)
            assert signed_in(response), f"{algorithms_of(xml)} {refusal_reason()}"
            assert user_row("erin")
            seen.append("+".join(algorithms_of(xml)))
        return "; ".join(seen)
    finally:
        kc.baseline()


@check("encryption: known limitation, Keycloak's default XML Encryption 1.1 key transport is refused")
def t_encrypted_default(kc):
    try:
        kc.baseline(**{"saml.encrypt": "true", "saml.encryption.certificate": b64cert(f"{args.certs}/sp.crt")})
        kc.logout_everyone()
        _, saml_response, response = sign_in()
        used = "+".join(algorithms_of(xml_of(saml_response)))
        expect_refused(response, "xsd")
        return used
    finally:
        kc.baseline()


@check("encryption: required but plaintext, no key, other key, altered ciphertext, unsigned inside")
def t_encrypted_negative(kc):
    try:
        start_sp(8001, SIORF_SAML_WANT_ENCRYPTED_ASSERTIONS="true")
        client = browser()
        saml_response = idp_answer(client, begin(client))
        expect_refused(post_acs(client, saml_response, 8001), "encrypted", 8001)
        kc.baseline(**encrypted_client())
        kc.logout_everyone()
        client = browser()
        saml_response = idp_answer(client, begin(client))
        assert signed_in(post_acs(client, saml_response, 8001)), refusal_reason(8001)
        for override in ({"SIORF_SAML_SP_CERT_FILE": None, "SIORF_SAML_SP_KEY_FILE": None},
                         {"SIORF_SAML_SP_CERT_FILE": f"{args.certs}/other.crt",
                          "SIORF_SAML_SP_KEY_FILE": f"{args.certs}/other.key"}):
            kc.logout_everyone()
            client = browser()
            saml_response = idp_answer(client, begin(client))  # started and signed by the correct SP
            start_sp(8001, **override)
            expect_refused(post_acs(client, saml_response, 8001), "", 8001)
        kc.logout_everyone()
        client = browser()
        xml = xml_of(idp_answer(client, begin(client)))
        values = re.findall(r"CipherValue>([^<]+)<", xml)
        data = bytearray(base64.b64decode(values[-1]))
        data[len(data) // 2] ^= 1
        expect_refused(post_acs(client, encode(xml.replace(values[-1], base64.b64encode(bytes(data)).decode()))))
        kc.baseline(**encrypted_client(**{"saml.assertion.signature": "false", "saml.server.signature": "true"}))
        kc.logout_everyone()
        _, _, response = sign_in()
        expect_refused(response, "signed")
    finally:
        stop_sp(8001)
        kc.baseline()

def logout_session():
    reset_users()
    client, _, response = sign_in()
    assert signed_in(response), refusal_reason()
    assert me(client).status_code == 200 and kc_ref.sessions("erin")
    return client


@check("slo: SP-initiated logout ends the platform and Keycloak sessions")
def t_slo_sp(kc):
    kc.logout_everyone()
    client = logout_session()
    refresh = client.cookies.get("refresh_token")
    response = client.post(f"{SP}{API}/logout")
    url = response.json().get("saml_logout_url")
    assert response.status_code == 200 and url, response.text
    query = parse_qs(urlsplit(url).query)
    assert "Signature" in query and "SAMLRequest" in query, "LogoutRequest is not signed"
    answer = client.get(url)
    for _ in range(4):
        location = answer.headers.get("location", "")
        if location.startswith(SLS):
            break
        answer = client.get(urljoin(str(answer.url), location))
    assert answer.headers.get("location", "").startswith(SLS), f"{answer.status_code} {answer.text[:200]}"
    back = answer.headers["location"]
    assert "SAMLResponse=" in back and "Signature=" in back
    done = client.get(back)
    assert done.status_code == 303 and done.headers["location"] == "/login", f"{done.status_code} {refusal_reason()}"
    assert not kc.sessions("erin"), "Keycloak session still alive"
    assert browser().post(f"{SP}{API}/refresh", json={"refresh_token": refresh}).status_code == 401
    replay = browser().get(back)
    assert replay.status_code == 400, f"LogoutResponse replay: {replay.status_code}"


def idp_logout_redirect(client):
    """Log out at Keycloak; returns the signed LogoutRequest URL it sends to the SP."""
    response = client.get(f"{IDP}/realms/{REALM}/protocol/openid-connect/logout")
    for _ in range(6):
        location = response.headers.get("location", "")
        if location.startswith(SLS):
            return location
        if location:
            response = client.get(urljoin(str(response.url), location))
            continue
        action, fields = form_of(response.text)
        assert action, f"{response.status_code} {response.text[:300]}"
        response = client.post(urljoin(str(response.url), action), data=fields)
    raise AssertionError("Keycloak did not send a LogoutRequest")


@check("slo: IdP-initiated logout revokes the platform session; forged and replayed requests refused")
def t_slo_idp(kc):
    kc.logout_everyone()
    client = logout_session()
    url = idp_logout_redirect(client)
    parts = urlsplit(url)
    pairs = parts.query.split("&")
    anonymous = browser()
    unsigned = "&".join(p for p in pairs if not p.startswith(("Signature=", "SigAlg=")))
    assert anonymous.get(parts._replace(query=unsigned).geturl()).status_code == 400, "unsigned accepted"
    altered = "&".join(p if not p.startswith("Signature=") else "Signature=" + quote(base64.b64encode(b"0" * 256), safe="")
                       for p in pairs)
    assert anonymous.get(parts._replace(query=altered).geturl()).status_code == 400, "bad signature accepted"
    request = parse_qs(parts.query)["SAMLRequest"][0]
    xml = zlib.decompress(base64.b64decode(request), -15).decode()
    forged_xml = xml.replace(">erin<", ">frank<")
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    forged = base64.b64encode(compressor.compress(forged_xml.encode()) + compressor.flush()).decode()
    swapped = "&".join(p if not p.startswith("SAMLRequest=") else "SAMLRequest=" + quote(forged, safe="") for p in pairs)
    assert anonymous.get(parts._replace(query=swapped).geturl()).status_code == 400, "forged NameID accepted"
    assert anonymous.get(parts._replace(query=parts.query + "&" + pairs[0]).geturl()).status_code == 400
    assert me(client).status_code == 200, "a refused request ended the session"
    time.sleep(1.1)
    answer = anonymous.get(url)       # no platform cookies: only the IdP signature authorises this
    assert answer.status_code in (302, 303), f"{answer.status_code} {refusal_reason()}"
    back = answer.headers["location"]
    assert back.startswith(IDP) and "SAMLResponse=" in back and "Signature=" in back
    assert me(client).status_code == 401, "platform session survived IdP logout"
    final = client.get(back)
    assert final.status_code in (200, 302, 303), f"Keycloak refused our LogoutResponse: {final.status_code} {final.text[:200]}"
    assert not kc.sessions("erin")
    assert browser().get(url).status_code == 400, "replayed LogoutRequest accepted"


@check("slo: without an SP key logout stays local and the SLS endpoint is off")
def t_slo_off(kc):
    start_sp(8001, SIORF_SAML_SP_CERT_FILE=None, SIORF_SAML_SP_KEY_FILE=None)
    try:
        # The platform answers anonymous requests for anything that is "not found" with 401.
        assert browser().get(f"{SP_HOST}:8001{API}/saml/sls?SAMLRequest=x").status_code in (401, 404)
        assert browser().post(f"{SP}{API}/login", json={"username": "x", "password": "y"}).status_code in (401, 429)
        assert "SingleLogoutService" not in browser().get(f"{SP_HOST}:8001{API}/saml/metadata").text
    finally:
        stop_sp(8001)


@check("negative: expired assertion (1 s lifetime, posted after the 300 s clock allowance)")
def t_expired(kc):
    if args.skip_expiry:
        return "SKIPPED (--skip-expiry)"
    try:
        kc.baseline(**{"saml.assertion.lifespan": "1"})
        kc.logout_everyone()
        client = browser()
        saml_response = idp_answer(client, begin(client))
        expiry = re.search(r'<saml:Conditions[^>]*NotOnOrAfter="([^"]+)"', xml_of(saml_response)).group(1)
        end = dt.datetime.fromisoformat(expiry.replace("Z", "+00:00")).timestamp()
        time.sleep(max(0, end + 305 - time.time()))
        return expect_refused(post_acs(client, saml_response))
    finally:
        kc.baseline()


def main():
    global args, kc_ref
    parser = argparse.ArgumentParser()
    parser.add_argument("--certs", required=True)
    parser.add_argument("--only", default="", help="comma-separated words matched against test names")
    parser.add_argument("--skip-expiry", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, "/app")

    kc = kc_ref = Keycloak()
    kc.provision()
    start_sp()
    kc.create_client(httpx.get(f"{SP}{API}/saml/metadata", verify=False).content)
    words = [w for w in args.only.split(",") if w]
    failed = 0
    for entry in results:
        name, function = entry[0], entry[1]
        if words and not any(w in name for w in words):
            continue
        try:
            detail = function(kc)
            print(f"PASS  {name}" + (f"  [{detail}]" if isinstance(detail, str) else ""), flush=True)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            print(f"FAIL  {name}  (line {frame.lineno}) {type(exc).__name__}: {str(exc)[:400]}", flush=True)
            if refusal_reason():
                print(f"      last refusal: {refusal_reason()}")
    for port in list(servers):
        stop_sp(port)
    print(f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
