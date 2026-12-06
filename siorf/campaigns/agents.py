"""Authorized agent ADMINISTRATION only: explicit enrollment, inventory, health, session visibility, certificate management, revocation, audit events.

Deliberately absent: any endpoint or method that sends work to an agent (no tasking, no command channel, no scheduling of actions, no persistence mechanisms). Agents can only
(1) enroll with a one-time token + CSR and (2) post signed heartbeats. Heartbeats are authenticated by a signature made with the key of the agent's current client certificate
(proof of possession) instead of a shared secret; timestamps must be fresh and strictly increasing, which blocks replay."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

from siorf.campaigns.governance import Actor, _err, _j, _l

CERT_DAYS_DEFAULT = 30
TOKEN_TTL_MAX = 24 * 3600
HEARTBEAT_SKEW = 120
ONLINE_S, STALE_S = 120, 600


class AgentCA:
    """Small internal CA used to sign agent client certificates. The CA key sits on the application host (EVIDENCE/AGENT_CA_DIR); for production use an HSM/KMS-backed CA."""

    def __init__(self, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate):
        self._key, self.cert = key, cert

    @classmethod
    def load(cls, directory: Optional[str] = None) -> "AgentCA":
        d = directory or os.getenv("AGENT_CA_DIR", os.path.join("storage", "keys"))
        kp, cp = os.path.join(d, "agent_ca_key.pem"), os.path.join(d, "agent_ca_cert.pem")
        if os.path.exists(kp) and os.path.exists(cp):
            with open(kp, "rb") as f:
                key = serialization.load_pem_private_key(f.read(), None)
            with open(cp, "rb") as f:
                return cls(key, x509.load_pem_x509_certificate(f.read()))
        if os.getenv("ENVIRONMENT", "").lower() == "production" and os.getenv("AGENT_CA_ALLOW_GENERATE", "false").lower() not in ("1", "true", "yes"):
            raise RuntimeError("no agent CA key/cert found in AGENT_CA_DIR and generating one is disabled in production: provision agent_ca_key.pem/agent_ca_cert.pem from your secret store/HSM export, or set AGENT_CA_ALLOW_GENERATE=true for a first bootstrap")
        os.makedirs(d, exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Anaveshak Agent CA")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(key, hashes.SHA256()))
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(cp, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        return cls(key, cert)

    @property
    def pem(self) -> str:
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    def sign_csr(self, csr_pem: str, agent_id: str, workspace_id: str, days: int) -> Dict[str, Any]:
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
        except Exception:
            raise _err("invalid CSR (PEM PKCS#10 expected)", 422)
        if not csr.is_signature_valid:
            raise _err("CSR signature is invalid", 422)
        pub = csr.public_key()
        if isinstance(pub, rsa.RSAPublicKey) and pub.key_size < 2048:
            raise _err("RSA keys must be at least 2048 bits", 422)
        if not isinstance(pub, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey)):
            raise _err("unsupported key type (RSA, EC or Ed25519)", 422)
        now = dt.datetime.now(dt.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, agent_id), x509.NameAttribute(NameOID.ORGANIZATION_NAME, workspace_id[:60])])   # subject comes from the server, never the CSR
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(self.cert.subject).public_key(pub).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False).sign(self._key, hashes.SHA256()))
        def ts(attr: str) -> float:                       # cryptography < 42 only has naive-UTC not_valid_before/after
            v = getattr(cert, attr + "_utc", None) or getattr(cert, attr).replace(tzinfo=dt.timezone.utc)
            return v.timestamp()

        return {"pem": cert.public_bytes(serialization.Encoding.PEM).decode(), "serial": format(cert.serial_number, "x"), "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                "not_before": ts("not_valid_before"), "not_after": ts("not_valid_after")}


def verify_agent_signature(cert_pem: str, message: bytes, signature_b64: str) -> bool:
    try:
        pub = x509.load_pem_x509_certificate(cert_pem.encode()).public_key()
        sig = base64.b64decode(signature_b64)
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            pub.verify(sig, message)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def heartbeat_message(agent_id: str, ts: float, report_digest: str) -> bytes:
    return f"anaveshak-heartbeat|{agent_id}|{ts!r}|{report_digest}".encode()


def report_digest(report: Dict[str, Any]) -> str:
    """Wire contract, shared with agent/anaveshak_agent/protocol.py: json.dumps with sorted keys and the DEFAULT separators (", " and ": "), ASCII-escaped. Deliberately not the
    compact canonical form used elsewhere; changing it would reject every deployed agent."""
    return hashlib.sha256(_j(report).encode()).hexdigest()


class AgentMixin:
    async def _agent_event(self, ws: str, agent_id: str, action: str, actor: str, detail: Optional[Dict[str, Any]] = None) -> None:
        await self.db.execute("INSERT INTO cg_agent_events (event_id,workspace_id,agent_id,action,actor,detail,occurred_at) VALUES (?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, agent_id, action, actor, _j(detail or {}), self._now()))
        await self._audit_log(actor, f"agent.{action}", {"workspace_id": ws, "agent_id": agent_id, **(detail or {})})

    async def _agent(self, ws: str, aid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM cg_agents WHERE workspace_id=? AND agent_id=?", (ws, aid))
        if not a:
            raise _err("agent not found", 404)
        return a

    async def create_agent(self, ws: str, actor: Actor, name: str, ttl_seconds: int = 3600) -> Dict[str, Any]:
        """Step 1 of explicit enrollment: an administrator registers the agent and receives a ONE-TIME token (shown once, stored only as a hash)."""
        await self.ensure_schema()
        name = (name or "").strip()
        if not name or len(name) > 100:
            raise _err("name must be 1-100 characters", 422)
        if not 60 <= ttl_seconds <= TOKEN_TTL_MAX:
            raise _err("ttl_seconds must be between 60 and 86400", 422)
        if await self.db.fetchone("SELECT 1 AS x FROM cg_agents WHERE workspace_id=? AND name=?", (ws, name)):
            raise _err("an agent with this name already exists", 409)
        aid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO cg_agents (agent_id,workspace_id,name,status,created_by,created_at) VALUES (?,?,?,?,?,?)", (aid, ws, name, "pending", actor.user_id, self._now()))
        tok = await self._new_token(ws, aid, actor.user_id, ttl_seconds)
        await self._agent_event(ws, aid, "registered", actor.user_id, {"name": name})
        return {"agent_id": aid, "name": name, "status": "pending", **tok}

    async def _new_token(self, ws: str, aid: str, by: str, ttl: int) -> Dict[str, Any]:
        raw = "anv_" + secrets.token_urlsafe(32)
        exp = self._now() + ttl
        await self.db.execute("DELETE FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (aid,))
        await self.db.execute("INSERT INTO cg_agent_tokens (token_hash,workspace_id,agent_id,created_by,expires_at) VALUES (?,?,?,?,?)", (hashlib.sha256(raw.encode()).hexdigest(), ws, aid, by, exp))
        return {"enrollment_token": raw, "token_expires_at": exp, "note": "shown once; only its hash is stored"}

    async def issue_renewal_token(self, ws: str, actor: Actor, aid: str, ttl_seconds: int = 3600) -> Dict[str, Any]:
        a = await self._agent(ws, aid)
        if a["status"] == "revoked":
            raise _err("agent is revoked; register a new agent", 409)
        tok = await self._new_token(ws, aid, actor.user_id, ttl_seconds)
        await self._agent_event(ws, aid, "renewal_token_issued", actor.user_id, {})
        return {"agent_id": aid, **tok}

    async def _ops_bound(self, agent_id: str) -> bool:
        """True if the agent was created through the Phase 4B operations layer. Such agents are governed by campaign, controller, endpoint and session policy there, so the
        Phase 4A gateway refuses them (otherwise it would be a way around those checks)."""
        try:
            return bool(await self.db.fetchone("SELECT 1 AS x FROM ro_agents WHERE agent_id=?", (agent_id,)))
        except Exception:
            return False                                           # ro_* tables not installed

    async def enroll(self, token: str, csr_pem: str, hostname: Optional[str], platform: Optional[str], version: Optional[str], remote_addr: Optional[str], cert_days: Optional[int] = None,
                     via_ops: bool = False) -> Dict[str, Any]:
        """Step 2 (called by the agent; token-gated, no user session): exchange the one-time token + CSR for a client certificate."""
        await self.ensure_schema()
        h = hashlib.sha256((token or "").encode()).hexdigest()
        t = await self.db.fetchone("SELECT * FROM cg_agent_tokens WHERE token_hash=?", (h,))
        if not t or t["used_at"] is not None or t["expires_at"] < self._now():
            raise _err("invalid, used or expired enrollment token", 401)
        a = await self._agent(t["workspace_id"], t["agent_id"])
        if not via_ops and await self._ops_bound(a["agent_id"]):
            raise _err("invalid, used or expired enrollment token", 401)
        if a["status"] == "revoked":
            raise _err("agent is revoked", 403)
        days = int(cert_days or int(os.getenv("AGENT_CERT_DAYS", CERT_DAYS_DEFAULT)))
        if not 1 <= days <= 365:
            raise _err("certificate lifetime must be 1-365 days", 422)
        cert = self.ca.sign_csr(csr_pem, a["agent_id"], a["workspace_id"], days)      # validate first so a bad CSR does not burn the token
        mark = self._now() + secrets.randbelow(10**6) / 1e9
        await self.db.execute("UPDATE cg_agent_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL", (mark, h))
        won = await self.db.fetchone("SELECT used_at FROM cg_agent_tokens WHERE token_hash=?", (h,))
        if not won or won["used_at"] != mark:
            raise _err("enrollment token was used concurrently", 409)
        ws, aid = a["workspace_id"], a["agent_id"]
        await self.db.execute("UPDATE cg_agent_certs SET status='superseded' WHERE agent_id=? AND status='active'", (aid,))
        await self.db.execute("INSERT INTO cg_agent_certs (serial,workspace_id,agent_id,fingerprint,not_before,not_after,pem,status,issued_by) VALUES (?,?,?,?,?,?,?,?,?)",
                              (cert["serial"], ws, aid, cert["fingerprint"], cert["not_before"], cert["not_after"], cert["pem"], "active", t["created_by"]))
        await self.db.execute("UPDATE cg_agents SET status='enrolled', hostname=?, platform=?, version=?, enrolled_at=COALESCE(enrolled_at,?) WHERE agent_id=?",
                              ((hostname or "")[:255] or None, (platform or "")[:100] or None, (version or "")[:50] or None, self._now(), aid))
        await self._agent_event(ws, aid, "enrolled", f"agent:{aid}", {"serial": cert["serial"], "fingerprint": cert["fingerprint"], "remote_addr": remote_addr, "not_after": cert["not_after"]})
        return {"agent_id": aid, "workspace_id": ws, "certificate_pem": cert["pem"], "ca_pem": self.ca.pem, "serial": cert["serial"], "not_after": cert["not_after"],
                "heartbeat": {"signed_with": "the private key of this certificate", "message": "anaveshak-heartbeat|<agent_id>|<ts repr>|<report digest>",
                              "report_digest": "sha256 hex of the report as JSON with sorted keys, ', ' and ': ' separators and non-ASCII escaped (Python json.dumps(report, sort_keys=True)); compact JSON is rejected"}}

    async def heartbeat(self, agent_id: str, ts: float, report: Dict[str, Any], signature_b64: str, remote_addr: Optional[str]) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM cg_agents WHERE agent_id=?", (agent_id,))
        cert = await self.db.fetchone("SELECT * FROM cg_agent_certs WHERE agent_id=? AND status='active'", (agent_id,)) if a else None
        bad = _err("heartbeat rejected", 401)                       # one generic error: do not reveal whether the agent exists
        if not a or not cert or a["status"] != "enrolled" or cert["not_after"] < self._now() or await self._ops_bound(agent_id):
            raise bad
        now = self._now()
        if abs(now - ts) > HEARTBEAT_SKEW:
            raise bad
        digest = report_digest(report)
        if not verify_agent_signature(cert["pem"], heartbeat_message(agent_id, ts, digest), signature_b64):
            raise bad
        health = _l(a["health"], {}) or {}
        if ts <= float(health.get("last_agent_ts", 0)):
            raise bad                                               # replay or reordering
        ws = a["workspace_id"]
        health = {"last_agent_ts": ts, "report": {k: report[k] for k in list(report)[:20]}}
        await self.db.execute("UPDATE cg_agents SET last_seen=?, health=?, version=COALESCE(?,version) WHERE agent_id=?", (now, _j(health), str(report.get("version"))[:50] if report.get("version") else None, agent_id))
        s = await self.db.fetchone("SELECT session_id FROM cg_agent_sessions WHERE agent_id=? AND ended_at IS NULL AND last_seen>? ORDER BY started_at DESC LIMIT 1", (agent_id, now - STALE_S))
        if s:
            await self.db.execute("UPDATE cg_agent_sessions SET last_seen=?, remote_addr=? WHERE session_id=?", (now, remote_addr, s["session_id"]))
        else:
            await self.db.execute("UPDATE cg_agent_sessions SET ended_at=?, end_reason='timeout' WHERE agent_id=? AND ended_at IS NULL", (now, agent_id))
            await self.db.execute("INSERT INTO cg_agent_sessions (session_id,workspace_id,agent_id,started_at,last_seen,remote_addr,agent_version) VALUES (?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), ws, agent_id, now, now, remote_addr, str(report.get("version") or "")[:50] or None))
            await self._agent_event(ws, agent_id, "session_started", f"agent:{agent_id}", {"remote_addr": remote_addr})
        return {"ok": True, "server_time": now}

    def _health_of(self, a: Dict[str, Any], cert: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if a["status"] == "revoked":
            state = "revoked"
        elif a["status"] == "pending":
            state = "awaiting_enrollment"
        elif not a["last_seen"]:
            state = "never_seen"
        else:
            age = self._now() - a["last_seen"]
            state = "online" if age <= ONLINE_S else "stale" if age <= STALE_S else "offline"
        days_left = ((cert["not_after"] - self._now()) / 86400) if cert else None
        return {"state": state, "last_seen": a["last_seen"], "cert_days_left": None if days_left is None else round(days_left, 1), "cert_expiring": bool(days_left is not None and days_left < 7),
                "cert_expired": bool(days_left is not None and days_left <= 0)}

    async def list_agents(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        out = []
        for a in await self.db.fetchall("SELECT * FROM cg_agents WHERE workspace_id=? ORDER BY created_at DESC LIMIT 1000", (ws,)):
            cert = await self.db.fetchone("SELECT * FROM cg_agent_certs WHERE agent_id=? AND status='active'", (a["agent_id"],))
            out.append({**{k: a[k] for k in ("agent_id", "name", "status", "hostname", "platform", "version", "created_by", "created_at", "enrolled_at", "revoked_at", "revoke_reason")},
                        "health": self._health_of(a, cert), "certificate": None if not cert else {"serial": cert["serial"], "fingerprint": cert["fingerprint"], "not_after": cert["not_after"]}})
        return out

    async def get_agent(self, ws: str, aid: str) -> Dict[str, Any]:
        a = await self._agent(ws, aid)
        certs = await self.db.fetchall("SELECT serial,fingerprint,not_before,not_after,status,revoked_at,revoke_reason,issued_by FROM cg_agent_certs WHERE agent_id=? ORDER BY not_before DESC", (aid,))
        sessions = await self.db.fetchall("SELECT session_id,started_at,last_seen,remote_addr,agent_version,ended_at,end_reason FROM cg_agent_sessions WHERE agent_id=? ORDER BY started_at DESC LIMIT 50", (aid,))
        events = await self.db.fetchall("SELECT event_id,action,actor,detail,occurred_at FROM cg_agent_events WHERE agent_id=? ORDER BY occurred_at DESC LIMIT 100", (aid,))
        active = next((c for c in certs if c["status"] == "active"), None)
        return {"agent_id": aid, "name": a["name"], "status": a["status"], "hostname": a["hostname"], "platform": a["platform"], "version": a["version"], "created_by": a["created_by"],
                "created_at": a["created_at"], "enrolled_at": a["enrolled_at"], "health": self._health_of(a, active), "last_report": (_l(a["health"], {}) or {}).get("report"), "certificates": certs,
                "sessions": sessions, "events": [{**e, "detail": _l(e["detail"], {})} for e in events]}

    async def revoke_agent(self, ws: str, actor: Actor, aid: str, reason: str) -> Dict[str, Any]:
        a = await self._agent(ws, aid)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if a["status"] == "revoked":
            raise _err("agent already revoked", 409)
        now = self._now()
        await self.db.execute("UPDATE cg_agents SET status='revoked', revoked_at=?, revoked_by=?, revoke_reason=? WHERE agent_id=?", (now, actor.user_id, reason[:500], aid))
        await self.db.execute("UPDATE cg_agent_certs SET status='revoked', revoked_at=?, revoke_reason=? WHERE agent_id=? AND status IN ('active','superseded')", (now, reason[:500], aid))
        await self.db.execute("UPDATE cg_agent_sessions SET ended_at=?, end_reason='revoked' WHERE agent_id=? AND ended_at IS NULL", (now, aid))
        await self.db.execute("DELETE FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (aid,))
        await self._agent_event(ws, aid, "revoked", actor.user_id, {"reason": reason[:500]})
        return {"agent_id": aid, "status": "revoked"}

    async def revoke_certificate(self, ws: str, actor: Actor, serial: str, reason: str) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self.db.fetchone("SELECT * FROM cg_agent_certs WHERE workspace_id=? AND serial=?", (ws, serial))
        if not c:
            raise _err("certificate not found", 404)
        if c["status"] == "revoked":
            raise _err("certificate already revoked", 409)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        await self.db.execute("UPDATE cg_agent_certs SET status='revoked', revoked_at=?, revoke_reason=? WHERE serial=?", (self._now(), reason[:500], serial))
        await self._agent_event(ws, c["agent_id"], "certificate_revoked", actor.user_id, {"serial": serial, "reason": reason[:500]})
        return {"serial": serial, "status": "revoked"}

    async def revocation_list(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT serial,agent_id,fingerprint,revoked_at,revoke_reason FROM cg_agent_certs WHERE workspace_id=? AND status='revoked' ORDER BY revoked_at DESC", (ws,))
