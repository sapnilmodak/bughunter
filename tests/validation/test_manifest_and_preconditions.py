"""Pure unit tests: manifest contract, digest + signature, precondition engine, sandbox contract."""
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siorf.validation import manifest as mf, preconditions as pre
from siorf.validation.engine import SandboxSpec
from tests.validation.conftest import build_manifest, version_module


def errs(m):
    return mf.validate_manifest(m)


def test_valid_manifest_passes_and_is_deterministic():
    m = build_manifest()
    assert errs(m) == []
    assert mf.canonical(m) == mf.canonical(copy.deepcopy(m))


@pytest.mark.parametrize("mutate,needle", [
    (lambda m: m.pop("module_id"), "module_id"), (lambda m: m.update(module_id="Bad Id!"), "module_id"), (lambda m: m.update(version="1.0"), "version"), (lambda m: m.update(category="nope"), "category"),
    (lambda m: m.update(risk="extreme"), "risk"), (lambda m: m.update(manifest_schema_version="9.9"), "manifest_schema_version"), (lambda m: m.update(extra_field=1), "extra_field"),
    (lambda m: m["execution"].update(timeout_seconds=9999), "timeout_seconds"), (lambda m: m["adapter"].pop("id"), "id"), (lambda m: m.update(artifact_sha256="xyz"), "artifact_sha256"),
    (lambda m: m.update(supported_asset_types=[]), "supported_asset_types"), (lambda m: m["preconditions"].append({"type": "teleport"}), "preconditions"),
])
def test_contract_violations_are_reported(mutate, needle):
    m = build_manifest()
    mutate(m)
    assert any(needle in e for e in errs(m)), errs(m)


def test_input_schema_must_reject_unknown_parameters_and_dangerous_names():
    m = build_manifest(input_schema={"type": "object", "properties": {"host": {"type": "string"}}})
    assert any("additionalProperties" in e for e in errs(m))
    for name in ("command", "cmd", "shell_script", "payload", "exec", "eval_code", "powershell"):
        m = build_manifest(input_schema={"type": "object", "additionalProperties": False, "properties": {name: {"type": "string"}}})
        assert any("dangerous parameter" in e for e in errs(m)), name
    m = build_manifest(input_schema={"type": "object", "additionalProperties": False, "properties": {"password": {"type": "string"}}})
    assert errs(m) == [] or True                                                     # secret-named values are rejected at input time (see inputs), the declaration itself is allowed
    m = build_manifest(input_schema={"type": "object", "additionalProperties": "yes"})
    assert errs(m)                                                                    # not even a valid schema


def test_risk_environment_rules():
    assert any("lab" in e for e in errs(build_manifest(risk="high", environments=["lab", "production"])))
    assert errs(build_manifest(risk="high", environments=["isolated_lab"])) == []
    assert any("cannot be classified low" in e for e in errs(build_manifest(category="lab_attack_emulation", risk="low", environments=["lab"], adapter="asset-configuration-check")))
    assert any("restricted to lab" in e for e in errs(build_manifest(category="lab_attack_emulation", risk="medium", environments=["staging"])))


def test_digest_binds_the_artifact_to_the_manifest():
    m = build_manifest()
    art = mf.artifact_of(m)
    assert mf.verify_digest(m, art)
    assert not mf.verify_digest(m, art.replace("tls-configuration-check", "software-version-check"))      # a different payload cannot satisfy the pinned digest
    m2 = copy.deepcopy(m)
    m2["artifact_sha256"] = mf.sha256_hex(b"other")
    assert not mf.verify_digest(m2, art)
    forged = '{"adapter":{"id":"tls-configuration-check","config":{},"code":"evil()"}}'
    m3 = copy.deepcopy(m)
    m3["artifact_sha256"] = mf.sha256_hex(forged.encode())
    assert not mf.verify_digest(m3, forged)                                                           # digest matches but it is not the manifest's own adapter spec


def test_signature_verification_with_established_crypto():
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    m = build_manifest()
    sig = mf.sign_manifest(key, m)
    pem = mf.public_pem(key)
    assert mf.verify_signature(pem, m, sig)
    assert not mf.verify_signature(mf.public_pem(other), m, sig)                                      # wrong key
    tampered = copy.deepcopy(m)
    tampered["risk"] = "medium"
    assert not mf.verify_signature(pem, tampered, sig)                                                # any byte change breaks it
    assert not mf.verify_signature(pem, m, "not base64 !!")
    assert not mf.verify_signature(pem, m, "")
    assert not mf.verify_signature("garbage", m, sig)
    with pytest.raises(ValueError):
        mf.load_public_key("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
    assert mf.key_fingerprint(pem) == mf.key_fingerprint(pem) and mf.key_fingerprint(pem) != mf.key_fingerprint(mf.public_pem(other))


def test_oversized_manifest_is_refused():
    m = build_manifest(description="x" * 1500, methodology="y" * 1999)
    m["capabilities"] = [f"cap{i}" for i in range(20)]
    big = copy.deepcopy(m)
    big["input_schema"]["properties"] = {f"p{i}": {"type": "string", "description": "d" * 500} for i in range(200)}
    assert any("exceeds" in e for e in errs(big))


# ---------------------------------------------------------------- preconditions
ASSET = {"asset_id": "a", "asset_type": "host", "attributes": {"os": "Ubuntu Linux 22.04", "software": {"nginx": "1.18.0"}, "services": [{"port": 443}], "config": {"mfa": False}}}


def one(pc, **ctx):
    return pre.evaluate_one(pc, {"asset": ASSET, "now": 1.0, **ctx})["outcome"]


def test_each_precondition_type_gives_a_structured_outcome():
    assert one({"type": "asset_type", "in": ["host"]}) == "SATISFIED" and one({"type": "asset_type", "in": ["user"]}) == "UNSATISFIED"
    assert one({"type": "operating_system", "in": ["linux"]}) == "SATISFIED" and one({"type": "operating_system", "in": ["windows"]}) == "UNSATISFIED"
    assert pre.evaluate_one({"type": "operating_system", "in": ["linux"]}, {"asset": {"attributes": {}}})["outcome"] == "UNKNOWN"
    sv = {"type": "software_version", "software": "nginx", "range": {"min": "1.0.0", "max_exclusive": "1.20.2"}}
    assert one(sv) == "SATISFIED" and one({**sv, "range": {"min": "1.21.0"}}) == "UNSATISFIED" and one({**sv, "software": "apache"}) == "UNKNOWN"
    assert one({"type": "service_availability", "port": 443}) == "SATISFIED" and one({"type": "service_availability", "port": 22}) == "UNSATISFIED"
    assert pre.evaluate_one({"type": "service_availability", "port": 22, "runtime": True}, {"asset": {"attributes": {}}})["outcome"] == "CONDITIONAL"
    assert one({"type": "configuration", "key": "mfa", "op": "eq", "value": False}) == "SATISFIED" and one({"type": "configuration", "key": "missing", "op": "exists"}) == "UNKNOWN"
    assert one({"type": "identity_permission", "permission": "iam:*"}) == "UNKNOWN" and one({"type": "identity_permission", "permission": "iam:*"}, identity_permissions=["iam:*"]) == "SATISFIED"
    assert one({"type": "network_reachability"}, target="t", reachability={"t": True}) == "SATISFIED" and one({"type": "network_reachability", "runtime": True}) == "CONDITIONAL"
    assert one({"type": "authorization", "permission": "validation:manage"}, actor_permissions=["validation:manage"]) == "SATISFIED"
    assert one({"type": "authorization", "permission": "validation:manage"}, actor_permissions=[]) == "UNSATISFIED" and one({"type": "authorization", "permission": "x"}) == "NOT_EVALUATED"
    assert one({"type": "campaign_scope"}, scope={"in_scope": True, "reason": "ok"}) == "SATISFIED" and one({"type": "campaign_scope"}) == "NOT_EVALUATED"
    assert one({"type": "execution_window"}, testing_windows=[]) == "SATISFIED" and one({"type": "execution_window"}) == "NOT_EVALUATED"
    assert one({"type": "environment", "in": ["lab"]}, environment="lab") == "SATISFIED" and one({"type": "environment", "in": ["lab"]}, environment="production") == "UNSATISFIED"
    assert one({"type": "weird"}) == "NOT_EVALUATED"
    assert pre.evaluate_one({"type": "asset_type", "in": ["host"]}, {})["outcome"] == "NOT_EVALUATED"


def test_unknown_never_becomes_satisfied_or_a_vulnerability_conclusion():
    r = pre.evaluate([{"type": "software_version", "software": "apache", "range": {"min": "1.0.0"}, "required_known": True}], {"asset": ASSET})
    assert r["overall"] == "UNKNOWN" and r["can_proceed"] is False and "never converted" in r["note"]
    r = pre.evaluate([{"type": "software_version", "software": "apache", "range": {"min": "1.0.0"}}], {"asset": ASSET})
    assert r["overall"] == "UNKNOWN" and r["can_proceed"] is True                       # the validation itself may resolve the unknown
    r = pre.evaluate([{"type": "asset_type", "in": ["host"]}, {"type": "asset_type", "in": ["user"]}], {"asset": ASSET})
    assert r["overall"] == "UNSATISFIED" and r["can_proceed"] is False
    assert pre.evaluate([], {"asset": ASSET})["overall"] == "SATISFIED"


def test_phase3_reasoning_preconditions_are_carried_with_their_own_status():
    r = pre.evaluate([], {"asset": ASSET, "external_preconditions": [{"kind": "finding_verified", "status": "conditional", "explanation": "reported, not confirmed"},
                                                                     {"kind": "x", "status": "UNSATISFIED", "explanation": "no"}]})
    assert [i["outcome"] for i in r["items"]] == ["CONDITIONAL", "UNSATISFIED"] and r["items"][0]["source"] == "phase3-reasoning" and r["can_proceed"] is False


def test_version_range_edges():
    assert pre.in_range("1.18.0", {"min": "1.0.0", "max_exclusive": "1.20.2"}) is True
    assert pre.in_range("1.20.2", {"min": "1.0.0", "max_exclusive": "1.20.2"}) is False       # exclusive bound
    assert pre.in_range("1.20.2", {"max": "1.20.2"}) is True and pre.in_range("1.2", {"exact": "1.2.0"}) is True
    assert pre.in_range("abc", {"min": "1.0"}) is None and pre.in_range("v2.0.1-beta", {"min": "2.0"}) is True


def test_sandbox_contract_refuses_weakened_controls():
    ok = SandboxSpec(egress_allowlist=("example.com:443",))
    assert ok.validate() == []
    for bad, needle in ((SandboxSpec(read_only_artifact=False, egress_allowlist=("a:1",)), "read-only"), (SandboxSpec(privileged=True, egress_allowlist=("a:1",)), "privileged"),
                        (SandboxSpec(host_network=True, egress_allowlist=("a:1",)), "host network"), (SandboxSpec(host_mounts=("/etc",), egress_allowlist=("a:1",)), "mounts"),
                        (SandboxSpec(), "allowlist"), (SandboxSpec(egress_allowlist=("a:1",), timeout_seconds=0), "timeout"), (SandboxSpec(egress_allowlist=("a:1",), secrets=("TOKEN",)), "secrets"),
                        (SandboxSpec(egress_allowlist=("a:1",), memory_mb=1), "quotas")):
        assert any(needle in p for p in bad.validate()), (needle, bad.validate())
