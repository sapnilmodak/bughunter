"""Regression tests: ownership on binary-analysis sub-routes, xrefs, hex view,
disassembly paging, pause, notes storage and DEX class names."""

import asyncio
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import binary_analysis as router
from siorf.api.services.binary_analysis_service import BinaryAnalysisService
from siorf.binary_analysis.internal_re import dex_summary
from siorf.storage.database import Database

OWNER = {"user_id": "alice", "role": "operator", "permissions": []}
OTHER = {"user_id": "mallory", "role": "operator", "permissions": []}
ADMIN = {"user_id": "root", "role": "admin", "permissions": []}


def _status(coroutine):
    with pytest.raises(HTTPException) as caught:
        asyncio.run(coroutine)
    return caught.value.status_code


def _service(**extra):
    row = {"analysis_id": "a1", "uploaded_by": "alice", "status": "completed", "progress": {},
           "results": {}, "statistics": {}}
    return SimpleNamespace(
        get_analysis=AsyncMock(return_value=row),
        get_analysis_progress_only=AsyncMock(return_value=row),
        **extra,
    )


def test_sub_routes_reject_a_non_owner_before_touching_data():
    service = _service(get_exploit=AsyncMock())
    calls = [
        router.get_analysis_progress("a1", service, OTHER),
        router.get_exploit("a1", "e1", service, OTHER),
        router.add_comment("a1", 1, "x", service, OTHER),
        router.get_comments("a1", None, service, OTHER),
        router.add_bookmark("a1", 1, None, service, OTHER),
        router.get_bookmarks("a1", service, OTHER),
        router.annotate_instruction("a1", 1, "x", "note", service, OTHER),
        router.get_annotations("a1", None, service, OTHER),
    ]
    assert [_status(call) for call in calls] == [403] * len(calls)
    service.get_exploit.assert_not_called()


def test_foreign_exploit_and_fuzz_ids_are_not_served():
    foreign = {"analysis_id": "someone-else", "exploit_data": {"poc": {"code": "secret"}}}
    service = _service(get_exploit=AsyncMock(return_value=foreign),
                       get_fuzzing_results=AsyncMock(return_value=foreign))
    assert _status(router.get_poc("a1", "e1", service, OWNER)) == 404
    assert _status(router.get_fuzzing_results("a1", "f1", service, OWNER)) == 404


def test_list_hides_other_users_analyses_but_keeps_legacy_rows(tmp_path):
    async def run():
        db = Database(str(tmp_path / "list.db"))
        await db.connect()
        try:
            service = BinaryAnalysisService(db)
            for name, owner in (("mine", "alice"), ("theirs", "mallory"), ("legacy", None)):
                await service.save_analysis(name, name, "h", "static", {}, uploaded_by=owner)
            ids = {}
            for user in (OWNER, ADMIN, {"role": "operator", "permissions": []}):
                body = await router.list_analyses(None, None, 50, 0, service, user)
                ids[user.get("user_id")] = {item["analysis_id"] for item in body["items"]}
            return ids
        finally:
            await db.close()

    ids = asyncio.run(run())
    assert ids["alice"] == {"mine", "legacy"}
    assert ids["root"] == {"mine", "theirs", "legacy"}
    assert ids[None] == {"legacy"}


def test_progress_updates_cannot_undo_a_pause(tmp_path, monkeypatch):
    monkeypatch.setattr(router, "PAUSE_POLL_SECONDS", 0.01)

    async def run():
        db = Database(str(tmp_path / "pause.db"))
        await db.connect()
        try:
            service = BinaryAnalysisService(db)
            await service.save_analysis("a1", "f", "h", "static", {}, status="running")
            await service.update_analysis_status("a1", "paused")
            await service.update_analysis_status("a1", "running", {"progress": 0.5}, keep_paused=True)
            await service.save_analysis("a1", "f", "h", "static", {}, status="running")
            assert await service.get_status("a1") == "paused"

            steps = []

            async def work():
                await router._wait_while_paused("a1", service)
                steps.append("continued")
                return "done"

            # The time budget (0.05s) is not spent while paused.
            runner = asyncio.ensure_future(router._run_with_active_timeout(work(), "a1", service, 0.05))
            await asyncio.sleep(0.2)
            assert not runner.done() and not steps
            await service.update_analysis_status("a1", "running")  # resume
            assert await runner == "done"
            with pytest.raises(asyncio.TimeoutError):
                await router._run_with_active_timeout(asyncio.sleep(5), "a1", service, 0.05)
        finally:
            await db.close()

    asyncio.run(run())


def test_xrefs_match_text_operands():
    instructions = [
        {"address": 0x1000, "mnemonic": "call", "operands": ["0x401000"], "length": 5},
        {"address": 0x1005, "mnemonic": "mov", "operands": ["eax", "DWORD PTR [0x401000]"], "length": 6},
        {"address": 0x400ff0, "mnemonic": "lea", "operands": ["rax", "QWORD PTR [rip++0x9]"], "length": 7},
        {"address": 0x2000, "mnemonic": "mov", "operands": ["eax", "DWORD PTR [rbp++0x401000]"], "length": 6},
        {"address": 0x2006, "mnemonic": "ret", "operands": [], "length": 1},
    ]
    service = _service()
    service.get_analysis.return_value["results"] = {"static_analysis": {"instructions": instructions}}
    body = asyncio.run(router.get_cross_references("a1", 0x401000, service, OWNER))
    assert [ref["address"] for ref in body["references"]] == [0x1000, 0x1005, 0x400ff0]


def test_hex_view_reads_the_stored_upload(tmp_path):
    root = tmp_path / "uploads"
    (root / "ab").mkdir(parents=True)
    (root / "ab" / "abc_1").write_bytes(b"\x7fELF-body")
    files = SimpleNamespace(file_storage=SimpleNamespace(storage_path=root))
    service = _service()
    service.get_analysis.return_value["results"] = {"analysis_source": {"file_id": "abc_1"}}
    body = asyncio.run(router.get_hex_view("a1", 1, 3, service, files, OWNER))
    assert (body["hex"], body["ascii"], body["file_size"]) == (b"ELF".hex(), "ELF", 9)


def test_disassembly_can_page_away_from_the_focused_address():
    instructions = [{"address": i, "mnemonic": "nop", "operands": [], "length": 1} for i in range(30)]
    service = _service()
    service.get_analysis.return_value["results"] = {"static_analysis": {"instructions": instructions}}

    def page(offset):
        return asyncio.run(router.get_disassembly("a1", 20, 5, offset, service, None, OWNER))

    assert page(None)["offset"] == 20
    assert page(0)["items"][0]["address"] == 0
    assert page(25)["items"][0]["address"] == 25


def test_dex_class_names_resolve_by_table_index():
    # Strings 0..249 are fillers, 250 is the class descriptor: past the string preview limit.
    names = [f"s{i}" for i in range(250)] + ["Lcom/example/Main;"]
    string_ids_off, type_ids_off = 112, 112 + 4 * len(names)
    class_defs_off = type_ids_off + 4 * 2
    data_off = class_defs_off + 32
    blobs, offsets = b"", []
    for name in names:
        offsets.append(data_off + len(blobs))
        blobs += bytes([len(name)]) + name.encode() + b"\x00"
    header = bytearray(112)
    header[:8] = b"dex\n035\x00"
    struct.pack_into("<IIII", header, 56, len(names), string_ids_off, 2, type_ids_off)
    struct.pack_into("<II", header, 96, 1, class_defs_off)
    # type 0 is not a class descriptor; type 1 is the class.
    type_ids = struct.pack("<II", 0, 250)
    class_def = struct.pack("<8I", 1, 1, 0, 0, 0xFFFFFFFF, 0, 0, 0)
    data = bytes(header) + struct.pack(f"<{len(names)}I", *offsets) + type_ids + class_def + blobs

    summary = dex_summary(data, max_strings=200)
    assert summary["classes"][0]["class"] == "Lcom/example/Main;"
    assert len(summary["strings"]) == 200
