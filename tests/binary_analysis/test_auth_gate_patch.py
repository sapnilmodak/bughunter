"""Unit tests for the admin/CISO auth-gate bypass demonstration proposer."""

import hashlib

from siorf.binary_analysis.exploit.auth_gate_patch import (
    build_confirmation_brief,
    find_gate_site,
    is_auth_gate_finding,
    propose_auth_bypass,
    va_to_file_offset,
)


# A section mapping VA 0x1000..0x1050 to file offset 0x100.
SECTION = {"sh_offset": 0x100, "sh_size": 0x50, "sh_addr": 0x1000}
GATE_VA = 0x1010
GATE_OFF = 0x100 + (GATE_VA - 0x1000)  # 0x110


def _content_with_je():
    buf = bytearray(0x200)
    buf[GATE_OFF] = 0x74  # JE
    buf[GATE_OFF + 1] = 0x10  # rel8 +0x10
    return bytes(buf)


def _je_instruction():
    return {
        "address": GATE_VA,
        "bytes": "7410",
        "mnemonic": "je",
        "operands": ["0x1022"],
        "length": 2,
    }


def test_is_auth_gate_finding_classifies():
    assert is_auth_gate_finding({"type": "client_side_auth"})
    assert is_auth_gate_finding({"type": "x", "description": "local login check"})
    assert is_auth_gate_finding({"type": "x", "evidence": {"note": "license activation"}})
    assert not is_auth_gate_finding({"type": "buffer_overflow", "description": "stack smash"})
    assert not is_auth_gate_finding("nope")


def test_va_to_file_offset():
    assert va_to_file_offset([SECTION], GATE_VA) == GATE_OFF
    assert va_to_file_offset([SECTION], 0x9999) is None


def test_find_gate_site_nearest_after_finding():
    site = find_gate_site([_je_instruction()], finding_address=0x1000)
    assert site and site["instruction"]["address"] == GATE_VA
    assert site["selected_by"] == "nearest_after_finding"


def test_find_gate_site_explicit_address_must_be_jcc():
    nonjcc = {"address": 0x1010, "bytes": "90", "mnemonic": "nop", "operands": [], "length": 1}
    site = find_gate_site([nonjcc], gate_address=0x1010)
    assert site and site.get("error")


def test_propose_produces_three_exportable_strategies():
    content = _content_with_je()
    out = propose_auth_bypass(
        content=content,
        sections=[SECTION],
        instructions=[_je_instruction()],
        finding={"type": "client_side_auth", "address": 0x1000, "confidence_tier": "confirmed"},
    )
    assert out["applicable"] is True
    assert out["exportable"] is True
    assert out["gate"]["offset_verified"] is True
    strategies = {c["strategy"]: c for c in out["candidates"]}
    assert set(strategies) == {"invert_conditional", "force_branch", "nop_conditional"}
    assert strategies["invert_conditional"]["new_hex"] == "7510"  # JE -> JNE
    assert strategies["force_branch"]["new_hex"] == "eb10"        # -> JMP rel8
    assert strategies["nop_conditional"]["new_hex"] == "9090"     # fall through
    for c in strategies.values():
        assert c["file_offset"] == GATE_OFF
        assert c["patch"] == {"offset": GATE_OFF, "hex": c["new_hex"]}


def test_propose_not_exportable_when_offset_unmappable():
    # No section contains the address -> offset cannot be mapped honestly.
    out = propose_auth_bypass(
        content=_content_with_je(),
        sections=[],
        instructions=[_je_instruction()],
        finding={"type": "client_side_auth", "address": 0x1000},
    )
    assert out["applicable"] is True
    assert out["exportable"] is False
    assert out["export_note"]
    assert all(c["exportable"] is False and "patch" not in c for c in out["candidates"])


def test_propose_not_applicable_without_conditional_branch():
    nop = {"address": 0x1010, "bytes": "90", "mnemonic": "nop", "operands": [], "length": 1}
    out = propose_auth_bypass(
        content=_content_with_je(),
        sections=[SECTION],
        instructions=[nop],
        finding={"type": "client_side_auth", "address": 0x1000},
    )
    assert out["applicable"] is False
    assert out["candidates"] == []


def test_near_jcc_invert_and_force():
    # 0F 84 (JE near) + rel32 00 01 00 00.
    content = bytearray(0x200)
    raw = bytes([0x0F, 0x84, 0x00, 0x01, 0x00, 0x00])
    content[GATE_OFF:GATE_OFF + 6] = raw
    inst = {"address": GATE_VA, "bytes": raw.hex(), "mnemonic": "je", "operands": [], "length": 6}
    out = propose_auth_bypass(
        content=bytes(content),
        sections=[SECTION],
        instructions=[inst],
        finding={"type": "client_side_auth", "address": 0x1000},
    )
    strategies = {c["strategy"]: c for c in out["candidates"]}
    assert strategies["invert_conditional"]["new_hex"] == bytes([0x0F, 0x85, 0x00, 0x01, 0x00, 0x00]).hex()
    assert strategies["force_branch"]["new_hex"] == bytes([0x90, 0xE9, 0x00, 0x01, 0x00, 0x00]).hex()
    assert strategies["nop_conditional"]["new_hex"] == ("90" * 6)


def test_confirmation_brief_shape_and_markdown():
    content = _content_with_je()
    proposal = propose_auth_bypass(
        content=content,
        sections=[SECTION],
        instructions=[_je_instruction()],
        finding={"type": "client_side_auth", "address": 0x1000, "confidence_tier": "confirmed"},
    )
    chosen = proposal["candidates"][0]
    patched = bytearray(content)
    patched[GATE_OFF:GATE_OFF + 2] = bytes.fromhex(chosen["new_hex"])
    brief = build_confirmation_brief(
        analysis_id="A1",
        filename="thickclient.exe",
        finding={"type": "client_side_auth", "severity": "high",
                 "description": "local login gate", "confidence_tier": "confirmed"},
        proposal=proposal,
        original_sha256=hashlib.sha256(content).hexdigest(),
        patched_sha256=hashlib.sha256(bytes(patched)).hexdigest(),
        selected_strategy=chosen["strategy"],
        requested_by="u-admin",
    )
    assert brief["confirmation_type"] == "auth_gate_bypass_demonstration"
    assert brief["proof"]["modified_build_produced"] is True
    assert brief["proof"]["original_sha256"] != brief["proof"]["patched_sha256"]
    assert len(brief["remediation"]) >= 3
    assert brief["signoff"]["decision"] is None
    md = brief["markdown"]
    assert "Auth-Gate Bypass" in md
    assert "Sign-off (ADMIN / CISO only)" in md
    assert "Remediation" in md
