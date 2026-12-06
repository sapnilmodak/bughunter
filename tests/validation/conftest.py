"""Fixtures for Phase 4C: re-uses the Phase 4A fixtures (templated SQLite DB, fake clock, CampaignService with a throw-away CA/evidence store) and adds the validation service,
a trusted publisher key and module builders."""
import json
import os
import time

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

os.environ.setdefault("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")

from tests.campaigns.conftest import *  # noqa: F401,F403
from tests.campaigns.conftest import ADMIN, LEAD, OP, APPR1, OBS, OUT, make_active  # noqa: F401
from tests.reasoning.conftest import put_asset

from siorf.campaigns.governance import Actor
from siorf.redteam_ops.service import OpsService  # noqa: F401  (creates ro_trust_anchors lazily)
from siorf.validation import manifest as mf
from siorf.validation.service import ValidationService

REG = Actor("reg", False, frozenset())
REV = Actor("rev", True, frozenset({"system:admin"}))
APR = Actor("apr", True, frozenset({"system:admin"}))


@pytest.fixture(scope="session")
def pubkey():
    return Ed25519PrivateKey.generate()


@pytest_asyncio.fixture
async def vs(svc, pubkey):
    v = ValidationService(svc)
    await v.ensure_schema()
    await OpsService(svc).ensure_schema()
    await v.add_publisher("w1", ADMIN, "Acme Security", mf.public_pem(pubkey))
    return v


def build_manifest(module_id="tls-check", version="1.0.0", adapter="tls-configuration-check", config=None, category="tls_certificate", risk="low", **over):
    cfg = config if config is not None else {"min_tls": "TLSv1.2", "min_cert_days": 14}
    m = {
        "manifest_schema_version": "1.0", "module_id": module_id, "name": module_id.replace("-", " ").title(), "description": "d", "version": version, "publisher": "Acme Security",
        "category": category, "risk": risk, "adapter": {"id": adapter, "config": cfg}, "artifact_sha256": "0" * 64, "capabilities": ["tls.inspect"],
        "supported_platforms": [], "supported_asset_types": ["host"], "methodology": "One TLS handshake to the authorised host and port; observe protocol and certificate.",
        "input_schema": {"type": "object", "additionalProperties": False, "required": ["host"], "properties": {"host": {"type": "string", "x-type": "hostname"}, "port": {"type": "integer", "x-type": "port", "default": 443}}},
        "preconditions": [{"type": "asset_type", "in": ["host"]}], "expected_observations": [{"name": "negotiated_protocol"}, {"name": "certificate_days_remaining"}],
        "evidence_requirements": {"capture": ["protocol", "certificate"], "redact": []}, "required_permissions": [], "execution": {"timeout_seconds": 20, "max_requests": 3, "max_output_bytes": 100000},
        "environments": ["lab", "development", "staging", "production", "isolated_lab"], "cleanup": {"required": False},
    }
    m.update(over)
    m["artifact_sha256"] = mf.sha256_hex(mf.artifact_of(m).encode())
    return m


def sign(m, key):
    return mf.sign_manifest(key, m), mf.artifact_of(m)


async def publish(vs, key, m, ws="w1", activate=True):
    sig, art = sign(m, key)
    await vs.register_module(ws, REG, m, sig, art)
    if activate:
        await vs.review(ws, REV, m["module_id"], m["version"], "approve", "reviewed")
        await vs.approve(ws, APR, m["module_id"], m["version"], "approved for lab use")
        await vs.activate(ws, APR, m["module_id"], m["version"])
    return m


def version_module(software="nginx", lo="1.0.0", hi="1.20.2", module_id="nginx-version", version="1.0.0"):
    return build_manifest(module_id=module_id, version=version, adapter="software-version-check", category="software_version_exposure", config={"software": software, "affected": {"min": lo, "max_exclusive": hi}, "advisory": "CVE-TEST"},
                          supported_asset_types=["host"], preconditions=[{"type": "asset_type", "in": ["host"]}, {"type": "campaign_scope"}],
                          input_schema={"type": "object", "additionalProperties": False, "required": ["asset_id"], "properties": {"asset_id": {"type": "string", "x-type": "asset_ref"}, "observed_version": {"type": "string", "maxLength": 40}}},
                          expected_observations=[{"name": "observed_version"}], capabilities=["version.compare"], methodology="Compare the recorded software version with the affected range; offline.")


def config_module(module_id="mfa-config", version="1.0.0"):
    return build_manifest(module_id=module_id, version=version, adapter="asset-configuration-check", category="identity_configuration",
                          config={"conditions": [{"key": "mfa_enforced", "op": "eq", "value": True}]},
                          input_schema={"type": "object", "additionalProperties": False, "required": ["asset_id"], "properties": {"asset_id": {"type": "string", "x-type": "asset_ref"}}},
                          capabilities=["config.read"], expected_observations=[{"name": "config.mfa_enforced"}], methodology="Evaluate the recorded MFA configuration of the asset; offline.")


async def asset(db, aid, key, attrs=None, ws="w1", atype="host"):
    await put_asset(db, ws, aid, atype, key, key, None, json.dumps(attrs or {}))


@pytest_asyncio.fixture
async def world(svc, vs, clock):
    """active campaign (example.com in scope, pay.example.com excluded) + assets with attributes."""
    camp = await make_active(svc, clock, "w1")
    w = type("W", (), {})()
    w.cid = camp["campaign_id"]
    await asset(svc.db, "h1", "app1.example.com", {"os": "Linux", "software": {"nginx": "1.18.0"}, "config": {"mfa_enforced": False}})
    await asset(svc.db, "h2", "app2.example.com", {"os": "Linux", "software": {"nginx": "1.25.1"}, "config": {"mfa_enforced": True}})
    await asset(svc.db, "h3", "pay.example.com", {"software": {"nginx": "1.18.0"}})
    await asset(svc.db, "h4", "other.org", {"software": {"nginx": "1.18.0"}})
    await asset(svc.db, "h5", "noinfo.example.com", {})
    return w
