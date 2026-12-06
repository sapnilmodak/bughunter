# SAML 2.0 sign-in: administrator setup

## What has been tested

| Identity provider | Status |
|---|---|
| Keycloak 26.4.7, self-hosted in Docker | Tested end to end with `scripts/saml_keycloak_e2e.py` (2026-11-27) |
| Okta (cloud) | **Untested.** Steps below are written from the product's settings, not verified |
| Microsoft Entra ID (cloud) | **Untested.** Steps below are written from the product's settings, not verified |
| Any other provider (ADFS, Ping, Google, ...) | Untested |

No vendor cloud identity provider has been exercised against this service. Run a trial
with a test application and a test user before relying on it.

## Requirements

* The API image must contain `python3-saml`, `xmlsec` and `lxml` (pinned in
  `requirements.txt`). Images built before those pins do not: rebuild the image.
  `GET /api/v1/auth/saml/status` says whether SAML is available and why not.
* The platform must be served over HTTPS (the sign-in cookie is `Secure; SameSite=None`).
* The API and identity provider clocks must agree (300 s allowance).

## Service provider values

| Value | Example | Variable |
|---|---|---|
| Entity ID (audience) | `https://sec.example.com/saml/sp` | `SIORF_SAML_SP_ENTITY_ID` |
| ACS URL (HTTP-POST) | `https://sec.example.com/api/v1/auth/saml/acs` | `SIORF_SAML_ACS_URL` |
| Single logout URL (HTTP-Redirect) | `https://sec.example.com/api/v1/auth/saml/sls` | `SIORF_SAML_SLS_URL` (default: derived from the ACS URL) |
| Metadata | `https://sec.example.com/api/v1/auth/saml/metadata` | |

## Settings

```
SIORF_SAML_ENABLED=true
SIORF_SAML_SP_ENTITY_ID=https://sec.example.com/saml/sp
SIORF_SAML_ACS_URL=https://sec.example.com/api/v1/auth/saml/acs
SIORF_SAML_IDP_ENTITY_ID=...          # the provider's entity id / issuer
SIORF_SAML_IDP_SSO_URL=...            # HTTP-Redirect sign-on URL
SIORF_SAML_IDP_CERT_FILE=/path/idp.pem   # or SIORF_SAML_IDP_CERT (certificate text)

# Optional: signed requests, encrypted assertions, single logout
SIORF_SAML_SP_CERT_FILE=/path/sp.crt
SIORF_SAML_SP_KEY_FILE=/path/sp.key
SIORF_SAML_WANT_ENCRYPTED_ASSERTIONS=false
SIORF_SAML_IDP_SLO_URL=...
SIORF_SAML_LOGOUT_REDIRECT=/login

# Attributes and provisioning
SIORF_SAML_USERNAME_ATTRIBUTE=        # empty: use the NameID
SIORF_SAML_GROUPS_ATTRIBUTE=groups
SIORF_SAML_JIT_PROVISION=true
```

Create the SP key pair on the server and keep the key readable only by the API:

```
openssl req -x509 -newkey rsa:3072 -nodes -days 730 -subj "/CN=anaveshak-saml-sp" -keyout sp.key -out sp.crt
```

With both files set, AuthnRequests and logout messages are signed (RSA-SHA256), the
certificate appears in the metadata and encrypted assertions can be decrypted. If only
one half loads, SAML reports itself unavailable instead of sending unsigned requests.
The encryption certificate is listed in the metadata only when
`SIORF_SAML_WANT_ENCRYPTED_ASSERTIONS=true`; otherwise upload it to the provider by hand.

## What the service requires from the provider

* The **assertion** must be signed, SHA-256 or stronger. Signing only the response, or
  using SHA-1, is refused.
* Response `Destination`, audience, `Recipient`, `InResponseTo` and an expiry must match.
* Only sign-in started from this platform works (no IdP-initiated sign-in).
* Encryption, if used: RSA key transport `rsa-oaep-mgf1p` (XML Encryption 1.0).
  XML Encryption 1.1 `rsa-oaep` with a separate `MGF` element is **refused** by the
  bundled library's schema check.

## Accounts, roles and groups

* With JIT on, the first sign-in creates a `viewer` account. With it off, the account
  must already exist (for example from SCIM).
* A local or OIDC account with the same user name is never signed in by SAML.
* Map provider groups under **Governance > Identity policy**. The highest mapped role
  applies; `admin` only if the policy allows it. Workspace mappings add membership;
  removing the group removes it at the next sign-in. A role change ends older sessions.
* SCIM-managed accounts take roles from SCIM, not from the assertion.
* **Require MFA**: for SAML the platform checks only the assertion's
  `AuthnContextClassRef` against the policy's accepted `acr` values. If the provider
  does not assert a listed value, every SAML sign-in is refused.

## Single logout

* Active when `SIORF_SAML_IDP_SLO_URL` and the SP key pair are set.
* HTTP-Redirect binding only. No POST or back-channel (SOAP) logout.
* Every logout message from the provider must be signed; unsigned ones are refused.
* Signing out of the platform sends the browser to the provider to end its session. As with
  password sign-in, refresh tokens are deleted and cookies cleared, but a copied access
  token stays valid until it expires (15 minutes). Provider-initiated logout voids it at once.
* A logout request from the provider ends **all** platform sessions of that account
  (sessions are not tracked per `SessionIndex`). With transient NameIDs only the most
  recent sign-in can be matched; use a persistent or user name NameID.

## Certificate rotation

One provider certificate is accepted at a time. Update `SIORF_SAML_IDP_CERT(_FILE)` at
the moment the provider switches keys; sign-ins fail in between.

## Keycloak (tested)

1. Set the variables. Entity ID `https://<keycloak>/realms/<realm>`; SSO and SLO URL
   `https://<keycloak>/realms/<realm>/protocol/saml`; certificate from
   `.../protocol/saml/descriptor` (the `X509Certificate` value).
2. Clients > Import client, with the platform's metadata file.
3. Client settings:
   * Sign documents: on. Sign assertions: **on**. Signature algorithm: `RSA_SHA256`.
   * Client signature required: on if the SP key pair is set (it holds `sp.crt`), else off.
   * Force POST binding: off. Name ID format: `username`.
   * Front channel logout: on. Logout Service **Redirect** Binding URL: the SLS URL.
4. Client scope of this client > Add mapper > **Group list**: attribute name `groups`,
   Full group path **off** (otherwise map `/name`).
5. Encryption (optional): Encrypt assertions on, upload `sp.crt`, and set the key
   algorithm to `rsa-oaep-mgf1p` (digest SHA-1). AES-256-GCM, AES-256-CBC and
   AES-128-CBC were tested. **Keycloak's default key algorithm (RSA-OAEP, XML Encryption
   1.1) does not work.** Client attributes, for scripted setup:
   `saml.encryption.algorithm=http://www.w3.org/2009/xmlenc11#aes256-gcm`,
   `saml.encryption.keyAlgorithm=http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`,
   `saml.encryption.digestMethod=http://www.w3.org/2000/09/xmldsig#sha1`.

Keycloak sends one attribute element per role by default; that is accepted. It asserts
`AuthnContextClassRef = ...:unspecified` by default, so "Require MFA" refuses sign-ins
unless the realm is configured to assert something else (not tested).

## Okta (untested)

1. Applications > Create App Integration > SAML 2.0.
2. Single sign-on URL: the ACS URL (also used as Recipient and Destination).
   Audience URI: the SP entity ID.
3. Name ID format and application username: an email or user name that stays stable.
4. Advanced settings: Response signed; **Assertion signature: signed**; RSA-SHA256.
   Optional: assertion encryption with `sp.crt` (choose RSA-OAEP with MGF1P); signed
   requests with `sp.crt`; single logout with the SLS URL, the SP entity ID as SP
   issuer and `sp.crt`.
5. Group attribute statement: name `groups`, with a filter selecting the groups to send.
6. Copy the sign-on URL, issuer, certificate (and logout URL) into the variables, then
   assign users to the application.

## Microsoft Entra ID (untested)

1. Enterprise applications > New application > Create your own (non-gallery) >
   Single sign-on > SAML.
2. Identifier: the SP entity ID. Reply URL: the ACS URL. Logout URL: the SLS URL.
3. Signing option: sign the SAML assertion (or response and assertion), SHA-256.
4. Attributes & Claims > add a group claim. By default Entra sends group **object IDs**
   under `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`: either set
   `SIORF_SAML_GROUPS_ATTRIBUTE` to that URI and map the IDs, or rename the claim to
   `groups`. Users in very many groups get a link instead of the list; limit the claim
   to groups assigned to the application.
5. From the setup page use Login URL, Microsoft Entra Identifier, the Base64 signing
   certificate and, for logout, Logout URL.
6. Optional: upload `sp.crt` as a verification certificate (signed requests) or as a
   token encryption certificate.
7. Single logout: this service refuses unsigned logout messages. We have not confirmed
   that Entra signs them; if logout fails, leave `SIORF_SAML_IDP_SLO_URL` empty.
8. "Require MFA": Entra reports MFA mainly through claims this service does not read.
   Enforce MFA with Entra Conditional Access instead and test before enabling the
   platform policy.

## Troubleshooting

The browser only sees "SAML sign-in failed". The reason is in the API log
(`SAML sign-in refused: ...` / `SAML logout refused: ...`) and in the audit trail.

## Re-running the Keycloak test

`scripts/saml_keycloak_e2e.py` describes the containers it needs (Keycloak, PostgreSQL
and the platform on one private Docker network).
