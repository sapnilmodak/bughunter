"""Certificate inventory, trust anchors and chain validation. Only PUBLIC certificate material is ever stored; private keys are refused at the door (a PEM containing a private
key is rejected, `key_reference` must look like an opaque reference to a secret store, never key material) and nothing here logs or returns key material.

Agent client certificates are issued by the Phase 4A internal CA (`CampaignService.ca`) during enrollment and mirrored into `ro_certificates` so they appear in the inventory
with their status; server certificates for controllers/endpoints are registered by an administrator and bound by reference."""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from siorf.campaigns.governance import Actor, _err
from siorf.redteam_ops.base import OpsBase

EXPIRING_DAYS = 14
KEYREF_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,20}:[A-Za-z0-9_./@:-]{1,180}$")          # e.g. vault:secret/anaveshak/ctl-1, kms:arn..., file:/run/secrets/x
PURPOSES = ("controller", "endpoint", "agent_client", "other")


def _ts(c: x509.Certificate, attr: str) -> float:
    v = getattr(c, attr + "_utc", None) or getattr(c, attr).replace(tzinfo=dt.timezone.utc)
    return v.timestamp()


def parse_certificate(pem: str) -> x509.Certificate:
    p = (pem or "").strip()
    if "PRIVATE KEY" in p.upper():
        raise _err("private keys must never be uploaded: send the public certificate only", 422)
    if len(p) > 20000:
        raise _err("certificate too large", 422)
    try:
        return x509.load_pem_x509_certificate(p.encode())
    except Exception:
        raise _err("invalid certificate (PEM X.509 expected)", 422)


def _verify_signed_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        pub = issuer.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        else:
            pub.verify(child.signature, child.tbs_certificate_bytes)
        return child.issuer == issuer.subject
    except (InvalidSignature, Exception):
        return False


class CertMixin(OpsBase):
    def cert_state(self, c: Dict[str, Any]) -> str:
        now = self._now()
        if c["status"] == "revoked":
            return "revoked"
        if c["status"] == "superseded":                                   # replaced by a rotation: no longer authenticates anything
            return "superseded"
        if c["not_after"] <= now:
            return "expired"
        if c["not_before"] > now + 60:
            return "not_yet_valid"
        if c["not_after"] - now < EXPIRING_DAYS * 86400:
            return "expiring"
        return "valid"

    async def cert_by_ref(self, ws: str, ref: str) -> Optional[Dict[str, Any]]:
        return await self.db.fetchone("SELECT * FROM ro_certificates WHERE workspace_id=? AND (cert_id=? OR fingerprint=?)", (ws, ref, ref))

    def _cert_out(self, c: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: c[k] for k in ("cert_id", "workspace_id", "purpose", "subject", "fingerprint", "serial", "not_before", "not_after", "status", "bound_to_kind", "bound_to_id", "key_reference",
                                 "registered_by", "registered_at", "revoked_at", "revoke_reason")}
        out["state"] = self.cert_state(c)
        out["days_remaining"] = round((c["not_after"] - self._now()) / 86400, 1)
        return out

    async def register_certificate(self, ws: str, actor: Actor, purpose: str, pem: str, bound_to_kind: Optional[str] = None, bound_to_id: Optional[str] = None,
                                   key_reference: Optional[str] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if purpose not in PURPOSES:
            raise _err(f"purpose must be one of {list(PURPOSES)}", 422)
        if key_reference and not KEYREF_RE.match(key_reference):
            raise _err("key_reference must be an opaque secret-store reference such as 'vault:secret/path' (never key material)", 422)
        cert = parse_certificate(pem)
        now = self._now()
        nb, na = _ts(cert, "not_valid_before"), _ts(cert, "not_valid_after")
        if na <= now:
            raise _err("certificate has already expired", 422)
        if bound_to_kind not in (None, "controller", "endpoint", "agent"):
            raise _err("bound_to_kind must be controller, endpoint or agent", 422)
        if bound_to_kind and bound_to_id:
            tbl = {"controller": ("ro_controllers", "controller_id"), "endpoint": ("ro_endpoints", "endpoint_id"), "agent": ("ro_agents", "agent_id")}[bound_to_kind]
            if not await self.db.fetchone(f"SELECT 1 AS x FROM {tbl[0]} WHERE workspace_id=? AND {tbl[1]}=?", (ws, bound_to_id)):
                raise _err("bound resource not found in this workspace", 404)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        if await self.db.fetchone("SELECT 1 AS x FROM ro_certificates WHERE workspace_id=? AND fingerprint=?", (ws, fp)):
            raise _err("this certificate is already registered", 409)
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        cid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ro_certificates (cert_id,workspace_id,purpose,subject,fingerprint,serial,not_before,not_after,pem,status,bound_to_kind,bound_to_id,key_reference,registered_by,registered_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (cid, ws, purpose, (cn[0].value if cn else cert.subject.rfc4514_string())[:200], fp, format(cert.serial_number, "x"), nb, na,
                                                                            cert.public_bytes(serialization.Encoding.PEM).decode(), "active", bound_to_kind, bound_to_id, key_reference, actor.user_id, now))
        await self._event(ws, None, actor.user_id, "certificate.registered", "certificate", cid, "success", {"purpose": purpose, "fingerprint": fp, "serial": format(cert.serial_number, "x"), "not_after": na}, corr)
        return self._cert_out(await self.cert_by_ref(ws, cid))

    async def mirror_agent_certificate(self, ws: str, agent_id: str, pem: str, serial: str, actor: str) -> None:
        cert = parse_certificate(pem)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        if await self.db.fetchone("SELECT 1 AS x FROM ro_certificates WHERE workspace_id=? AND fingerprint=?", (ws, fp)):
            return
        await self.db.execute("UPDATE ro_certificates SET status='superseded' WHERE workspace_id=? AND bound_to_kind='agent' AND bound_to_id=? AND status='active'", (ws, agent_id))
        await self.db.execute("INSERT INTO ro_certificates (cert_id,workspace_id,purpose,subject,fingerprint,serial,not_before,not_after,pem,status,bound_to_kind,bound_to_id,registered_by,registered_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (str(uuid.uuid4()), ws, "agent_client", agent_id, fp, serial, _ts(cert, "not_valid_before"), _ts(cert, "not_valid_after"),
                                                                       pem, "active", "agent", agent_id, actor, self._now()))

    async def list_certificates(self, ws: str, actor: Actor, purpose: Optional[str] = None, state: Optional[str] = None, bound_to_id: Optional[str] = None,
                                limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vis = await self.visibility(ws, actor)
        where, params = "workspace_id=?", [ws]
        for col, val in (("purpose", purpose), ("bound_to_id", bound_to_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        rows = await self.db.fetchall(f"SELECT * FROM ro_certificates WHERE {where} ORDER BY not_after ASC LIMIT 2000", tuple(params))
        if vis is not None:                                              # restrict to certificates of resources in visible campaigns
            keep = []
            for r in rows:
                cid = None
                if r["bound_to_kind"] == "agent":
                    x = await self.db.fetchone("SELECT campaign_id FROM ro_agents WHERE workspace_id=? AND agent_id=?", (ws, r["bound_to_id"])); cid = x and x["campaign_id"]
                elif r["bound_to_kind"] == "controller":
                    x = await self.db.fetchone("SELECT campaign_id FROM ro_controllers WHERE workspace_id=? AND controller_id=?", (ws, r["bound_to_id"])); cid = x and x["campaign_id"]
                elif r["bound_to_kind"] == "endpoint":
                    x = await self.db.fetchone("SELECT campaign_id FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, r["bound_to_id"])); cid = x and x["campaign_id"]
                if cid in vis:
                    keep.append(r)
            rows = keep
        items = [self._cert_out(r) for r in rows]
        if state:
            items = [i for i in items if i["state"] == state]
        total = len(items)
        limit, offset = self.page(limit, offset)
        return {"items": items[offset:offset + limit], "total": total, "limit": limit, "offset": offset,
                "summary": {s: sum(1 for i in items if i["state"] == s) for s in ("valid", "expiring", "expired", "revoked", "not_yet_valid", "superseded")}}

    async def agent_certificates(self, ws: str, actor: Actor, agent_id: str) -> List[Dict[str, Any]]:
        a = await self._agent_row(ws, agent_id, await self.visibility(ws, actor))
        rows = await self.db.fetchall("SELECT serial,fingerprint,not_before,not_after,status,revoked_at,revoke_reason,issued_by FROM cg_agent_certs WHERE workspace_id=? AND agent_id=? ORDER BY CASE WHEN status='active' THEN 0 ELSE 1 END, not_before DESC", (ws, a["agent_id"]))
        now = self._now()
        out = []
        for r in rows:
            state = "revoked" if r["status"] == "revoked" else "superseded" if r["status"] == "superseded" else "expired" if r["not_after"] <= now else "expiring" if r["not_after"] - now < EXPIRING_DAYS * 86400 else "valid"
            out.append({**r, "state": state, "days_remaining": round((r["not_after"] - now) / 86400, 1)})
        return out

    # ------------------------------------------------------------------ trust anchors
    async def add_trust_anchor(self, ws: str, actor: Actor, name: str, pem: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        cert = parse_certificate(pem)
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            bc = None
        if not bc or not bc.ca:
            raise _err("a trust anchor must be a CA certificate (basicConstraints CA:TRUE)", 422)
        if not _verify_signed_by(cert, cert):
            raise _err("trust anchors must be self-signed root certificates", 422)
        if _ts(cert, "not_valid_after") <= self._now():
            raise _err("certificate has expired", 422)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        if await self.db.fetchone("SELECT 1 AS x FROM ro_trust_anchors WHERE workspace_id=? AND fingerprint=? AND removed_at IS NULL", (ws, fp)):
            raise _err("this trust anchor is already registered", 409)
        aid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ro_trust_anchors (anchor_id,workspace_id,name,fingerprint,subject,not_after,pem,status,added_by,added_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (aid, ws, (name or "anchor")[:100], fp, cert.subject.rfc4514_string()[:300], _ts(cert, "not_valid_after"), cert.public_bytes(serialization.Encoding.PEM).decode(), "active", actor.user_id, self._now()))
        await self._event(ws, None, actor.user_id, "trust_anchor.added", "trust_anchor", aid, "success", {"fingerprint": fp, "name": name}, corr)
        return {"anchor_id": aid, "fingerprint": fp}

    async def remove_trust_anchor(self, ws: str, actor: Actor, anchor_id: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM ro_trust_anchors WHERE workspace_id=? AND anchor_id=? AND removed_at IS NULL", (ws, anchor_id))
        if not a:
            raise _err("trust anchor not found", 404)
        await self.db.execute("UPDATE ro_trust_anchors SET status='removed', removed_at=? WHERE anchor_id=?", (self._now(), anchor_id))
        await self._event(ws, None, actor.user_id, "trust_anchor.removed", "trust_anchor", anchor_id, "success", {"fingerprint": a["fingerprint"]}, corr)
        return {"anchor_id": anchor_id, "status": "removed"}

    async def list_trust_anchors(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        ca = self.cg.ca.cert
        out = [{"anchor_id": "platform-agent-ca", "name": "Anaveshak Agent CA", "source": "platform", "fingerprint": ca.fingerprint(hashes.SHA256()).hex(), "subject": ca.subject.rfc4514_string(),
                "not_after": _ts(ca, "not_valid_after"), "status": "active", "pem": self.cg.ca.pem}]
        for a in await self.db.fetchall("SELECT anchor_id,name,fingerprint,subject,not_after,status,pem,added_by,added_at FROM ro_trust_anchors WHERE workspace_id=? AND removed_at IS NULL ORDER BY added_at", (ws,)):
            out.append({**a, "source": "registered"})
        return out

    async def validate_chain(self, ws: str, pem: str, purpose: str = "client") -> Dict[str, Any]:
        """Leaf must be inside its validity period, issued directly by a trust anchor (platform CA or a registered root; one level, no intermediates) and, for clients,
        carry the clientAuth extended key usage. Revocation is checked against the platform inventory."""
        cert = parse_certificate(pem)
        now = self._now()
        problems: List[str] = []
        if _ts(cert, "not_valid_before") > now + 60:
            problems.append("certificate is not valid yet")
        if _ts(cert, "not_valid_after") <= now:
            problems.append("certificate has expired")
        anchors = [(a["name"], x509.load_pem_x509_certificate(a["pem"].encode())) for a in await self.list_trust_anchors(ws)]
        issuer = next((n for n, a in anchors if _verify_signed_by(cert, a)), None)
        if not issuer:
            problems.append("no trusted issuer: not signed by any trust anchor")
        if purpose == "client":
            try:
                eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
                    problems.append("missing clientAuth key usage")
            except x509.ExtensionNotFound:
                problems.append("missing extended key usage")
        fp = cert.fingerprint(hashes.SHA256()).hex()
        rev = await self.db.fetchone("SELECT 1 AS x FROM cg_agent_certs WHERE workspace_id=? AND fingerprint=? AND status='revoked'", (ws, fp))
        if rev:
            problems.append("certificate has been revoked")
        return {"valid": not problems, "issuer": issuer, "fingerprint": fp, "problems": problems, "min_tls": "TLS 1.2 (TLS 1.3 preferred and negotiated when available)"}

    async def certificate_overview(self, ws: str, actor: Actor) -> Dict[str, Any]:
        """Read-only summary for dashboards. Unlike list_trust_anchors() (used to make
        trust decisions, which must fail loudly), a missing platform Agent CA here is
        reported as an empty, flagged list rather than crashing the whole page -
        provisioning the CA is a deliberate operator action, not implied by viewing a
        summary."""
        lst = await self.list_certificates(ws, actor, limit=500)
        warnings = [i for i in lst["items"] if i["state"] in ("expiring", "expired")]
        agent_ca_provisioned = True
        try:
            anchors = await self.list_trust_anchors(ws)
        except RuntimeError:
            anchors, agent_ca_provisioned = [], False
        return {
            "summary": lst["summary"], "warnings": warnings[:50],
            "trust_anchors": [{k: a[k] for k in ("anchor_id", "name", "source", "fingerprint", "not_after", "status")} for a in anchors],
            "agent_ca_provisioned": agent_ca_provisioned,
        }
