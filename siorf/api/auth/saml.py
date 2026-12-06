"""SAML 2.0 service provider (SP-initiated sign-in, HTTP-Redirect out, HTTP-POST back,
single logout over HTTP-Redirect).

XML parsing, signature verification and decryption are done only by python3-saml
(SAML Toolkits, on top of xmlsec1). Disabled unless SIORF_SAML_ENABLED is true.

On top of the library's strict mode this module REQUIRES what the library only
checks when present: Destination, audience, a bearer SubjectConfirmationData in
the signed assertion with our Recipient, the InResponseTo of a request this SP
issued to this browser, and an expiry. Requests and assertion ids are single use.

With an SP certificate and key configured, sign-in and logout messages we send are
signed, and encrypted assertions can be decrypted. Logout messages we receive must
carry a valid IdP signature, in both directions, before anything else is looked at.
"""

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from siorf.api.auth.identity_schema import ensure_schema

REQUEST_LIFETIME = 600
CLOCK_SKEW = 300
MAX_LOGOUT_QUERY = 16_000
_LOGOUT_PREFIX = "logout:"
_LOGOUT_PARAMS = {"SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature"}
_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:"


class SamlError(Exception):
    """A response that must not sign anyone in (or a logout message to ignore)."""


@dataclass(frozen=True)
class SamlIdentity:
    name_id: str
    name_id_format: str
    username: str
    groups: List[str]
    authn_context: str
    session_index: str = ""
    name_qualifier: str = ""
    sp_name_qualifier: str = ""

    def session(self) -> Dict[str, str]:
        """What a later LogoutRequest has to repeat back to the identity provider."""
        return {"name_id": self.name_id, "name_id_format": self.name_id_format,
                "session_index": self.session_index, "name_qualifier": self.name_qualifier,
                "sp_name_qualifier": self.sp_name_qualifier}


@dataclass(frozen=True)
class LogoutMessage:
    """A verified logout message. For a request from the IdP, ``name_id`` names who to sign
    out and ``redirect_url`` carries our signed answer; for an answer to our own request
    both are empty."""
    name_id: str = ""
    redirect_url: str = ""


def _flag(name: str) -> bool:
    return (os.getenv(name) or "").strip().lower() in ("1", "true", "yes", "on")


def enabled() -> bool:
    return _flag("SIORF_SAML_ENABLED")


def _pem(name: str) -> str:
    """PEM text from ``name``, else from the file named by ``name_FILE``."""
    value = os.getenv(name, "")
    path = os.getenv(f"{name}_FILE", "")
    if not value and path:
        try:
            value = Path(path).read_text(encoding="ascii")
        except (OSError, UnicodeError):
            value = ""
    return value.strip()


def _config() -> Dict[str, str]:
    return {
        "sp_entity_id": os.getenv("SIORF_SAML_SP_ENTITY_ID", ""),
        "acs_url": os.getenv("SIORF_SAML_ACS_URL", ""),
        "idp_entity_id": os.getenv("SIORF_SAML_IDP_ENTITY_ID", ""),
        "idp_sso_url": os.getenv("SIORF_SAML_IDP_SSO_URL", ""),
        "idp_cert": _pem("SIORF_SAML_IDP_CERT"),
    }


def _optional() -> Dict[str, str]:
    acs = os.getenv("SIORF_SAML_ACS_URL", "")
    return {
        "sp_cert": _pem("SIORF_SAML_SP_CERT"),
        "sp_key": _pem("SIORF_SAML_SP_KEY"),
        "idp_slo_url": os.getenv("SIORF_SAML_IDP_SLO_URL", ""),
        "sls_url": os.getenv("SIORF_SAML_SLS_URL", "") or (acs[:-4] + "/sls" if acs.endswith("/acs") else ""),
    }


def slo_enabled() -> bool:
    """Single logout needs the IdP's logout URL and our key (its messages must be signed)."""
    return enabled() and all(_optional().values())


def _library():
    """The python3-saml classes, or SamlError when the native stack is not installed."""
    try:
        from onelogin.saml2.auth import OneLogin_Saml2_Auth
        from onelogin.saml2.response import OneLogin_Saml2_Response
        from onelogin.saml2.settings import OneLogin_Saml2_Settings
    except Exception as exc:  # ImportError, or an lxml/xmlsec version mismatch
        raise SamlError(f"SAML library unavailable: {exc}") from exc
    return OneLogin_Saml2_Auth, OneLogin_Saml2_Response, OneLogin_Saml2_Settings


def availability() -> Tuple[bool, str]:
    if not enabled():
        return False, "SAML sign-in is disabled (set SIORF_SAML_ENABLED=true)"
    missing = [f"SIORF_SAML_{k.upper()}" for k, v in _config().items() if not v]
    if missing:
        return False, f"SAML is not configured: set {', '.join(missing)}"
    # Never fall back to unsigned requests because half of the key pair did not load.
    optional = _optional()
    wants_key = _flag("SIORF_SAML_WANT_ENCRYPTED_ASSERTIONS") or any(
        os.getenv(f"SIORF_SAML_SP_{part}{suffix}") for part in ("CERT", "KEY") for suffix in ("", "_FILE"))
    if wants_key and not (optional["sp_cert"] and optional["sp_key"]):
        return False, ("SAML is misconfigured: set both SIORF_SAML_SP_CERT and SIORF_SAML_SP_KEY "
                       "(or the _FILE variants, readable by the API)")
    try:
        _library()
    except SamlError as exc:
        return False, str(exc)
    return True, "SAML sign-in available"


def settings() -> Dict[str, Any]:
    cfg, optional = _config(), _optional()
    signing = bool(optional["sp_cert"] and optional["sp_key"])
    result: Dict[str, Any] = {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": cfg["sp_entity_id"],
            "assertionConsumerService": {"url": cfg["acs_url"], "binding": _BINDING + "HTTP-POST"},
        },
        "idp": {
            "entityId": cfg["idp_entity_id"],
            "singleSignOnService": {"url": cfg["idp_sso_url"], "binding": _BINDING + "HTTP-Redirect"},
            "x509cert": cfg["idp_cert"],
        },
        "security": {
            "wantAssertionsSigned": True,
            "wantAssertionsEncrypted": _flag("SIORF_SAML_WANT_ENCRYPTED_ASSERTIONS"),
            "wantNameId": True,
            "wantAttributeStatement": False,
            # Keycloak (and others) send one <Attribute> element per value, e.g. its default "Role" list.
            "allowRepeatAttributeName": True,
            "rejectDeprecatedAlgorithm": True,
            "requestedAuthnContext": False,
            "authnRequestsSigned": signing,
            "logoutRequestSigned": signing,
            "logoutResponseSigned": signing,
        },
    }
    if signing:
        result["sp"].update(x509cert=optional["sp_cert"], privateKey=optional["sp_key"])
    if slo_enabled():
        result["sp"]["singleLogoutService"] = {"url": optional["sls_url"], "binding": _BINDING + "HTTP-Redirect"}
        result["idp"]["singleLogoutService"] = {"url": optional["idp_slo_url"],
                                                "binding": _BINDING + "HTTP-Redirect"}
    return result


def _request_data(post: Optional[Dict[str, str]] = None, url: str = "") -> Dict[str, Any]:
    """The URL comes from configuration, never from Host/forwarding headers."""
    parts = urlsplit(url or _config()["acs_url"])
    return {"https": "on" if parts.scheme == "https" else "off", "http_host": parts.netloc,
            "script_name": parts.path, "get_data": {}, "post_data": post or {}}


def metadata() -> str:
    _, _, Settings = _library()
    sp = Settings(settings(), sp_validation_only=True)
    xml = sp.get_sp_metadata()
    return xml.decode() if isinstance(xml, bytes) else xml


async def _remember_request(db: Any, request_id: str) -> None:
    await ensure_schema(db)
    now = time.time()
    await db.execute("DELETE FROM identity_saml_requests WHERE expires_at < ?", (now,))
    await db.execute("INSERT INTO identity_saml_requests (request_id, expires_at) VALUES (?, ?)",
                     (request_id, now + REQUEST_LIFETIME))


async def _consume_request(db: Any, request_id: str) -> bool:
    """True exactly once for a pending request id."""
    await ensure_schema(db)
    pending = await db.execute(
        "DELETE FROM identity_saml_requests WHERE request_id = ? AND expires_at >= ?", (request_id, time.time())
    )
    return bool(request_id and pending.rowcount)


async def _use_once(db: Any, message_id: str, expires_at: float) -> bool:
    await ensure_schema(db)
    await db.execute("DELETE FROM identity_saml_assertions WHERE expires_at < ?", (time.time(),))
    try:
        await db.execute("INSERT INTO identity_saml_assertions (assertion_id, expires_at) VALUES (?, ?)",
                         (message_id, expires_at))
    except Exception:  # primary key: seen before (any other database error also refuses)
        return False
    return True


async def start_login(db: Any) -> Tuple[str, str]:
    """(IdP redirect URL, request id)."""
    Auth, _, _ = _library()
    auth = Auth(_request_data(), settings())
    url = auth.login(return_to="/")
    request_id = auth.get_last_request_id()
    await _remember_request(db, request_id)
    return url, request_id


async def consume_response(db: Any, saml_response: str, request_id: str) -> SamlIdentity:
    """Validate a posted SAMLResponse that answers ``request_id`` (from the browser's cookie)."""
    _, Response, Settings = _library()
    cfg = _config()
    # One use, whatever the outcome.
    if not await _consume_request(db, request_id):
        raise SamlError("No sign-in request is pending for this browser")
    try:
        response = Response(Settings(settings()), saml_response)
        response.is_valid(_request_data({"SAMLResponse": saml_response}), request_id, raise_exceptions=True)
        if response.document.get("Destination") != cfg["acs_url"]:
            raise SamlError("Response Destination does not match this service")
        if cfg["sp_entity_id"] not in response.get_audiences():
            raise SamlError("Assertion has no audience restriction for this service")
        if response.get_in_response_to() != request_id:
            raise SamlError("Response does not answer our sign-in request")
        # Read from the assertion, whose signature the library has verified.
        confirmations = response._query_assertion(
            "/saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData"
        )
        if not any(c.get("InResponseTo") == request_id and c.get("Recipient") == cfg["acs_url"]
                   for c in confirmations):
            raise SamlError("Signed subject confirmation does not match this sign-in request")
        assertion_id = response.get_assertion_id()
        not_after = response.get_assertion_not_on_or_after()
        if not assertion_id or not not_after:
            raise SamlError("Assertion lacks an id or an expiry")
        attributes = response.get_attributes()
        name_id = response.get_nameid()
        name_id_format = response.get_nameid_format() or ""
        name_qualifier = response.get_nameid_nq() or ""
        sp_name_qualifier = response.get_nameid_spnq() or ""
        session_index = response.get_session_index() or ""
        contexts = response.get_authn_contexts()
    except SamlError:
        raise
    except Exception as exc:
        raise SamlError(str(exc)[:300]) from exc

    if not await _use_once(db, assertion_id, float(not_after) + CLOCK_SKEW):
        raise SamlError("Assertion was already used")

    attribute = os.getenv("SIORF_SAML_USERNAME_ATTRIBUTE", "")
    username = (attributes.get(attribute) or [""])[0] if attribute else name_id
    username = str(username or "").strip()
    if not name_id or not username or len(username) > 128:
        raise SamlError("Assertion does not carry a usable user name")
    groups = attributes.get(os.getenv("SIORF_SAML_GROUPS_ATTRIBUTE", "groups")) or []
    return SamlIdentity(name_id=name_id, name_id_format=name_id_format, username=username,
                        groups=[str(g) for g in groups if g], authn_context=contexts[0] if contexts else "",
                        session_index=session_index, name_qualifier=name_qualifier,
                        sp_name_qualifier=sp_name_qualifier)


async def start_logout(db: Any, session: Dict[str, str]) -> str:
    """IdP redirect URL carrying a signed LogoutRequest for a session from SamlIdentity.session()."""
    Auth, _, _ = _library()
    sls = _optional()["sls_url"]
    auth = Auth(_request_data(url=sls), settings())
    url = auth.logout(
        return_to="/", name_id=session.get("name_id"), session_index=session.get("session_index") or None,
        name_id_format=session.get("name_id_format") or None, nq=session.get("name_qualifier") or None,
        spnq=session.get("sp_name_qualifier") or None,
    )
    await _remember_request(db, _LOGOUT_PREFIX + auth.get_last_request_id())
    return url


async def consume_logout(db: Any, query_string: str) -> LogoutMessage:
    """Validate the signed logout message in a redirect-binding query string (as received)."""
    Auth, _, Settings = _library()
    cfg, optional = _config(), _optional()
    if len(query_string) > MAX_LOGOUT_QUERY:
        raise SamlError("Logout message is too large")
    # The signature is checked over the raw query, so each parameter must appear once, literally named.
    names = [part.split("=", 1)[0] for part in query_string.split("&")]
    if len(set(names)) != len(names) or not set(names) <= _LOGOUT_PARAMS:
        raise SamlError("Unexpected or repeated logout parameters")
    data = dict(parse_qsl(query_string, keep_blank_values=True))
    kinds = [k for k in ("SAMLRequest", "SAMLResponse") if k in data]
    if len(kinds) != 1 or not data.get("Signature") or not data.get("SigAlg"):
        raise SamlError("A logout message must be one signed SAMLRequest or SAMLResponse")
    request = {**_request_data(url=optional["sls_url"]), "get_data": data, "query_string": query_string,
               "validate_signature_from_qs": True}
    try:
        auth = Auth(request, settings())
        is_request = kinds[0] == "SAMLRequest"
        verify = auth.validate_request_signature if is_request else auth.validate_response_signature
        if not verify(data):
            raise SamlError(f"Logout signature refused: {auth.get_last_error_reason()}")

        from onelogin.saml2.logout_request import OneLogin_Saml2_Logout_Request
        from onelogin.saml2.logout_response import OneLogin_Saml2_Logout_Response
        from onelogin.saml2.utils import OneLogin_Saml2_Utils
        from onelogin.saml2.xml_utils import OneLogin_Saml2_XML

        library_settings = Settings(settings())
        if is_request:
            message = OneLogin_Saml2_Logout_Request(library_settings, data["SAMLRequest"])
            message.is_valid(request, raise_exceptions=True)
            root = OneLogin_Saml2_XML.to_etree(message.get_xml())
            issuer = OneLogin_Saml2_Logout_Request.get_issuer(root)
        else:
            message = OneLogin_Saml2_Logout_Response(library_settings, data["SAMLResponse"])
            root = message.document
            issuer = message.get_issuer()
        expected_tag = "LogoutRequest" if is_request else "LogoutResponse"
        if root.tag != "{urn:oasis:names:tc:SAML:2.0:protocol}" + expected_tag:
            raise SamlError("Wrong kind of logout message")
        if root.get("Destination") != optional["sls_url"]:
            raise SamlError("Logout Destination does not match this service")
        if issuer != cfg["idp_entity_id"]:
            raise SamlError("Logout message is not from our identity provider")

        if is_request:
            issued = float(OneLogin_Saml2_Utils.parse_SAML_to_time(root.get("IssueInstant")))
            if abs(time.time() - issued) > REQUEST_LIFETIME + CLOCK_SKEW:
                raise SamlError("Logout request is too old or from the future")
            name_id = OneLogin_Saml2_Logout_Request.get_nameid(root, key=optional["sp_key"])
            if not name_id or not root.get("ID"):
                raise SamlError("Logout request names nobody")
            if not await _use_once(db, _LOGOUT_PREFIX + root.get("ID"),
                                   issued + REQUEST_LIFETIME + 2 * CLOCK_SKEW):
                raise SamlError("Logout request was already used")
        else:
            in_response_to = root.get("InResponseTo") or ""
            if not in_response_to or not await _consume_request(db, _LOGOUT_PREFIX + in_response_to):
                raise SamlError("Logout response does not answer a pending logout")
            name_id = ""

        url = auth.process_slo(keep_local_session=True, request_id=None if is_request else in_response_to)
        if auth.get_errors():
            raise SamlError(f"Logout refused: {auth.get_errors()} {auth.get_last_error_reason() or ''}"[:300])
    except SamlError:
        raise
    except Exception as exc:
        raise SamlError(str(exc)[:300]) from exc
    return LogoutMessage(name_id=name_id, redirect_url=url if is_request else "")
