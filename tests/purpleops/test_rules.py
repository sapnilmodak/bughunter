"""Sigma / YARA / Suricata / platform-native engines with the real libraries and binary (skipped where missing), and the rule lifecycle. All rules and samples are synthetic, benign fixtures."""
import base64
import json
import socket
import struct

import pytest
import pytest_asyncio

from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.controls import ControlService
from siorf.purpleops.rules.engines import EngineUnavailable, PlatformNativeEngine, RuleError, SigmaEngine, SuricataEngine, YaraEngine, parse_suricata
from siorf.purpleops.rules.service import RuleService
from siorf.purpleops.telemetry.service import TelemetryService
from tests.campaigns.conftest import Actor
from tests.purpleops.conftest import ADMIN

pytestmark = pytest.mark.asyncio
AUTHOR, REVIEWER = Actor("author", False, frozenset({"purple:write"})), Actor("reviewer", False, frozenset({"purple:write"}))


def have(engine):
    try:
        engine.version()
        return True
    except EngineUnavailable:
        return False


sigma_ok = pytest.mark.skipif(not have(SigmaEngine()), reason="pySigma not installed")
yara_ok = pytest.mark.skipif(not have(YaraEngine()), reason="yara-python not installed")
suri_ok = pytest.mark.skipif(not have(SuricataEngine()), reason="suricata not installed")

SIGMA = """title: Synthetic failed logons
status: test
logsource:
  category: authentication
detection:
  sel:
    outcome: failure
    user.name|startswith: svc_
    source.ip|cidr: 192.0.2.0/24
  filt:
    host.name: lab*
  condition: sel and not filt
tags:
  - attack.t1110
level: high
"""
POS = [{"outcome": "FAILURE", "user": {"name": "svc_a"}, "source": {"ip": "192.0.2.9"}, "host": {"name": "web01"}}]
NEG = [{"outcome": "failure", "user": {"name": "svc_a"}, "source": {"ip": "192.0.2.9"}, "host": {"name": "lab7"}}, {"outcome": "failure", "user": {"name": "bob"}, "source": {"ip": "192.0.2.9"}},
       {"outcome": "failure", "user": {"name": "svc_a"}, "source": {"ip": "198.51.100.1"}}]
YARA = 'rule synthetic_marker { meta: author = "t" mitre = "T1027" strings: $a = "ANAVESHAK-TEST-MARKER" condition: $a }'
SURI = 'alert udp any any -> any 53 (msg:"synthetic test query"; content:"anaveshak-test"; sid:9000001; rev:2; metadata: mitre_technique_id T1071.004;)'


def pcap(payload: bytes, port: int = 53) -> str:
    """A one-packet synthetic UDP capture."""
    def checksum(b):
        s = sum(struct.unpack(f"!{len(b) // 2}H", b))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF
    udp = struct.pack("!HHHH", 40000, port, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton("10.0.0.1"), socket.inet_aton("10.0.0.2"))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    frame = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + udp
    return base64.b64encode(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame).decode()


@sigma_ok
async def test_sigma_compile_convert_and_match():
    e = SigmaEngine()
    r = e.compile(SIGMA)
    assert r["metadata"]["techniques"] == ["T1110"] and r["metadata"]["level"] == "high" and r["conversion"]["supported"], r
    assert "outcome" in r["conversion"]["queries"][0] and e.test(SIGMA, {"data": POS})["matched"] and not e.test(SIGMA, {"data": NEG})["matched"]


@sigma_ok
@pytest.mark.parametrize("condition,event,expected", [
    ("sel:\n    a|contains|all: [x, y]\n  condition: sel", {"a": "--x--y"}, True), ("sel:\n    a|contains|all: [x, y]\n  condition: sel", {"a": "x"}, False),
    ("sel:\n    a|re: '^ab+c$'\n  condition: sel", {"a": "abbbc"}, True), ("sel:\n    n|gte: 5\n  condition: sel", {"n": 4}, False), ("sel:\n    a: null\n  condition: sel", {"b": 1}, True),
    ("sel:\n    a|cased: ABC\n  condition: sel", {"a": "abc"}, False), ("keywords:\n    - marker\n  condition: keywords", {"deep": [{"m": "has MARKER here"}]}, True),
    ("sel1:\n    a: 1\n  sel2:\n    b: 2\n  condition: 1 of sel*", {"b": 2}, True), ("sel:\n    a: 'fo?*'\n  condition: sel", {"a": "food"}, True)])
async def test_sigma_modifiers(condition, event, expected):
    rule = f"title: t\nlogsource:\n  category: test\ndetection:\n  {condition}\n"
    assert SigmaEngine().test(rule, {"data": [event]})["matched"] is expected


@sigma_ok
@pytest.mark.parametrize("bad", ["", "not: [valid", "title: x\n", "title: x\nlogsource: {category: a}\ndetection:\n  sel: {a: 1}\n  condition: missing", "a: &x 1\nb: *x",
                                 "title: x\nlogsource: {}\ndetection:\n  sel: {a: 1}\n  condition: sel", SIGMA + "---\n" + SIGMA, "x" * 100_001])
async def test_invalid_sigma(bad):
    with pytest.raises(RuleError):
        SigmaEngine().compile(bad)


@yara_ok
async def test_yara_compile_scan_and_restrictions():
    e = YaraEngine()
    assert e.compile(YARA)["metadata"]["techniques"] == ["T1027"]
    assert e.test(YARA, {"kind": "text", "data": "xx ANAVESHAK-TEST-MARKER"})["matched"] and not e.test(YARA, {"kind": "file_b64", "data": base64.b64encode(b"clean").decode()})["matched"]
    for bad in ("rule x { condition: }", 'include "/etc/passwd"\nrule a { condition: true }', 'import "cuckoo"\nrule a { condition: true }', "", "rule a { condition: true }" + " " * 100_000):
        with pytest.raises(RuleError):
            e.compile(bad)


@yara_ok
async def test_yara_scan_timeout_is_enforced():
    slow = "rule slow { condition: for all i in (0..100000000) : ( for all j in (0..100000000) : ( i + j >= 0 ) ) }"
    with pytest.raises(RuleError, match="timed out|resource limit"):
        YaraEngine()._run(slow, b"x", timeout=1)


@pytest.mark.parametrize("bad", ["alert udp any any -> any 53 (msg:\"x\";)", "nonsense", SURI + "\n" + SURI, 'alert tcp any any -> any any (msg:"x"; lua:/tmp/x.lua; sid:1;)',
                                 'alert tcp any any -> any any (msg:"x"; flowbits:isset,missing; sid:2;)', 'alert tcp any any -> any any (msg:"x"; dataset:isset,a,load /etc/passwd; sid:3;)', 'alert tcp any any -> any any (msg:"x" sid:4)'])
async def test_suricata_static_checks(bad):
    with pytest.raises(RuleError):
        parse_suricata(bad)


@suri_ok
async def test_suricata_validates_and_matches_a_capture():
    e = SuricataEngine()
    assert e.compile(SURI)["metadata"]["techniques"] == ["T1071.004"]
    with pytest.raises(RuleError):
        e.compile('alert udp any any -> any 53 (msg:"x"; nosuchkeyword:1; sid:5;)')
    hit = e.test(SURI, {"data": pcap(b"..anaveshak-test..")})
    assert hit["matched"] and hit["alerts"][0]["sid"] == 9000001, hit
    assert not e.test(SURI, {"data": pcap(b"benign")})["matched"]
    with pytest.raises(RuleError, match="pcap"):
        e.test(SURI, {"data": base64.b64encode(b"not a capture").decode()})


PLATFORM_NATIVE = json.dumps({"name": "synthetic_marker", "strings": ["ANAVESHAK-TEST-MARKER"], "condition": "any", "tag": "T1027", "severity": "medium"})


async def test_platform_native_compile_and_match():
    e = PlatformNativeEngine()
    r = e.compile(PLATFORM_NATIVE)
    assert r["metadata"]["techniques"] == ["T1027"] and r["metadata"]["rule"]["condition"] == "any" and r["metadata"]["rule"]["severity"] == "medium", r
    assert e.test(PLATFORM_NATIVE, {"kind": "text", "data": "xx ANAVESHAK-TEST-MARKER"})["matched"]
    assert not e.test(PLATFORM_NATIVE, {"kind": "file_b64", "data": base64.b64encode(b"clean").decode()})["matched"]


@pytest.mark.parametrize("bad", [
    "not json at all",
    json.dumps([{"name": "a", "strings": ["x"]}]),                                    # more than one rule / not an object
    json.dumps({"strings": []}),                                                       # empty strings list
    json.dumps({"name": "a"}),                                                         # missing strings
    json.dumps({"name": "a", "strings": [123]}),                                       # wrong pattern type
    json.dumps({"name": "a", "strings": ["x"], "condition": "nonsense"}),              # unknown condition
    json.dumps({"name": "a", "strings": ["x"], "condition": "any", "bogus": 1}),       # unknown field
    json.dumps({"name": "a", "strings": [{"value": "zz", "type": "hex"}]}),            # invalid hex
    json.dumps({"name": "a", "strings": ["/(/"]}),                                     # invalid regex
    json.dumps({"name": "a", "strings": ["x"], "severity": "catastrophic"}),           # unknown severity
])
async def test_invalid_platform_native(bad):
    with pytest.raises(RuleError):
        PlatformNativeEngine().compile(bad)


async def test_platform_native_condition_shorthand_and_hex():
    rule = json.dumps({"name": "two-of", "strings": ["aaa", "bbb", "ccc"], "condition": "2"})
    e = PlatformNativeEngine()
    assert e.compile(rule)["metadata"]["rule"]["condition"] == "2 of them"
    assert e.test(rule, {"kind": "text", "data": "aaa bbb"})["matched"]
    assert not e.test(rule, {"kind": "text", "data": "aaa only"})["matched"]
    hexrule = json.dumps({"name": "hx", "strings": [{"value": "{41 41}", "type": "hex"}], "condition": "all"})
    assert PlatformNativeEngine().compile(hexrule)["metadata"]["rule"]["strings"][0]["value"] == "{41 41}"
    assert PlatformNativeEngine().test(hexrule, {"kind": "text", "data": "AA"})["matched"]


@pytest_asyncio.fixture
async def rules(db, clock):
    r = RuleService(db, clock=clock)
    await r.ensure_schema()
    return r


async def test_platform_native_create_validate_test_round_trip(rules):
    rid = (await rules.create("w1", AUTHOR, "pn1", "platform_native", PLATFORM_NATIVE))["rule_id"]
    v = await rules.validate("w1", AUTHOR, rid)
    assert v["valid"] and v["metadata"]["techniques"] == ["T1027"], v
    got = await rules.get("w1", rid)
    assert got["lifecycle"] == "review_required" and "T1027" in got["techniques"]
    await rules.add_case("w1", AUTHOR, rid, "pos", "match", "text", "xx ANAVESHAK-TEST-MARKER")
    await rules.add_case("w1", AUTHOR, rid, "neg", "no_match", "text", "nothing here")
    run = await rules.run_tests("w1", AUTHOR, rid)
    assert run["passed"] and all(x["passed"] for x in run["results"]), run
    assert (await rules.get("w1", rid))["last_test_passed"] is True


@sigma_ok
async def test_lifecycle_needs_validation_review_tests_and_separate_people(rules, db, clock):
    ctl = await ControlService(db, clock=clock).create("w1", ADMIN, {"name": "siem", "category": "siem", "vendor": "v", "product": "p"})
    rid = (await rules.create("w1", AUTHOR, "r1", "sigma", SIGMA))["rule_id"]

    async def refused(coro, code=409):
        with pytest.raises(IntelligenceError) as e:
            await coro
        assert e.value.status_code == code, str(e.value)
    await refused(rules.review("w1", REVIEWER, rid, "approve"))
    await refused(rules.run_tests("w1", AUTHOR, rid))
    assert (await rules.validate("w1", AUTHOR, rid))["valid"]
    await refused(rules.review("w1", AUTHOR, rid, "approve"), 403)
    assert (await rules.review("w1", REVIEWER, rid, "approve"))["lifecycle"] == "approved"
    await refused(rules.approve_deployment("w1", REVIEWER, rid, ctl["control_id"]))
    await rules.add_case("w1", AUTHOR, rid, "pos", "match", "events", POS)
    only_pos = await rules.run_tests("w1", AUTHOR, rid)
    assert not only_pos["passed"] and only_pos["lifecycle"] == "approved", "a rule without a negative case is not tested"
    await rules.add_case("w1", AUTHOR, rid, "neg", "no_match", "events", NEG)
    assert (await rules.run_tests("w1", AUTHOR, rid))["lifecycle"] == "tested"
    await refused(rules.approve_deployment("w1", AUTHOR, rid, ctl["control_id"]), 403)
    d = (await rules.approve_deployment("w1", REVIEWER, rid, ctl["control_id"]))["deployments"][0]["deployment_id"]
    assert (await rules.attest_deployment("w1", AUTHOR, rid, d, "ext-1", "imported by hand"))["deployment_status"] == "attested_unverified"
    v = await rules.verify_deployment("w1", AUTHOR, rid, d)
    assert not v["verified"] and "does not prove" in v["reason"]
    tel = TelemetryService(db, clock=clock)
    s = await tel.create_source("w1", ADMIN, "s", "generic", control_id=ctl["control_id"])
    clock.advance(5)
    await tel.ingest(await tel.source_row("w1", s["source_id"]), [{"timestamp": clock(), "category": "endpoint_alert", "rule_ref": "ext-1"}])
    assert (await rules.verify_deployment("w1", AUTHOR, rid, d))["verified"] and (await rules.get("w1", rid))["lifecycle"] == "monitoring"
    cur = await rules.get("w1", rid)
    new = await rules.new_version("w1", AUTHOR, rid, SIGMA.replace("svc_", "adm_"), "tighten", cur["row_version"])
    assert new["lifecycle"] == "draft" and new["deployed_version"] == 1 and new["last_test_passed"] is None
    assert any(line.startswith("-") for line in (await rules.compare("w1", rid, 1, 2))["diff"])
    back = await rules.rollback("w1", AUTHOR, rid, 1, new["row_version"])
    assert back["current_version"] == 3 and "svc_" in back["content"] and back["lifecycle"] == "draft"
    assert (await rules.versions("w1", rid))["total"] == 3
    await refused(rules.new_version("w1", AUTHOR, rid, SIGMA, "stale", 1))
    await refused(rules.retire("w1", AUTHOR, rid, "monitoring", "x"))
    await rules.retire("w1", AUTHOR, rid, "deprecated", "old")
    assert (await rules.retire("w1", AUTHOR, rid, "archived", "old"))["lifecycle"] == "archived"
    await refused(rules.get("w2", rid), 404)


async def test_missing_engine_leaves_rule_unvalidated(db, clock):
    class Gone:
        def compile(self, c):
            raise EngineUnavailable("not installed")
    r = RuleService(db, engines={"suricata": Gone()}, clock=clock)
    rid = (await r.create("w1", AUTHOR, "s", "suricata", SURI))["rule_id"]
    with pytest.raises(IntelligenceError) as e:
        await r.validate("w1", AUTHOR, rid)
    got = await r.get("w1", rid)
    assert e.value.status_code == 503 and got["lifecycle"] == "draft" and got["validation_status"] == "not_validated"
