"""Tests for regenerating disassembly from preserved analysis source files."""

import asyncio
from pathlib import Path

from siorf.api.routers import binary_analysis as router


class _FakeFileService:
    pass


def test_load_analysis_source_content_from_storage_path(tmp_path: Path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x90\xc3")

    content, hint = asyncio.run(
        router._load_analysis_source_content(
            {
                "analysis_source": {
                    "storage_path": str(sample),
                    "filename": "sample.bin",
                }
            },
            _FakeFileService(),
        )
    )

    assert content == b"\x90\xc3"
    assert hint == "sample.bin"


def test_recover_instructions_from_analysis_source_uses_direct_disassembly(monkeypatch, tmp_path: Path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x90\xc3")

    class _Inst:
        def __init__(self, address: int, mnemonic: str, raw: bytes):
            self.address = address
            self.mnemonic = mnemonic
            self.operands = []
            self.bytes = raw
            self.length = len(raw)

    class _FakeDisassembler:
        def disassemble_range(self, data, start_address=0, max_instructions=None):
            return [_Inst(start_address, "NOP", b"\x90"), _Inst(start_address + 1, "RET", b"\xc3")]

    async def _fake_prepare(content, *, hint_name, requested_architecture):
        return {
            "sections": [{"offset": 0, "size": len(content), "addr": 0x401000, "name": ".text", "Permissions": ["EXECUTE"]}],
            "disassembler": _FakeDisassembler(),
        }

    async def _fake_cleanup(context):
        return None

    monkeypatch.setattr(router, "_prepare_direct_disassembly_context", _fake_prepare)
    monkeypatch.setattr(router, "_cleanup_direct_disassembly_context", _fake_cleanup)

    recovered = asyncio.run(
        router._recover_instructions_from_analysis_source(
            {
                "analysis_source": {
                    "storage_path": str(sample),
                    "filename": "sample.bin",
                },
                "analysis_flow": {"disassembly_cpu": "x64"},
            },
            _FakeFileService(),
            limit=10,
        )
    )

    assert [inst["mnemonic"] for inst in recovered] == ["NOP", "RET"]
    assert recovered[0]["address"] == 0x401000


def test_persist_uploaded_analysis_source_stores_file_metadata(tmp_path: Path):
    sample = tmp_path / "upload.bin"
    sample.write_bytes(b"\x90\xc3")

    class _FakeStorage:
        async def save_file(self, file_content, original_filename, file_id=None):
            stored = tmp_path / "stored.bin"
            stored.write_bytes(file_content)
            return "file-123", stored, "hash-123"

    class _FakeDb:
        def __init__(self):
            self.saved = None
            self.version_row = None

        class _Txn:
            async def __aenter__(self):
                return None

            async def __aexit__(self, exc_type, exc, tb):
                return False

        def transaction(self):
            return self._Txn()

        async def save_file_metadata(self, **kwargs):
            self.saved = kwargs

        async def execute(self, query, params):
            self.version_row = params

    service = _FakeFileService()
    service.file_storage = _FakeStorage()
    service.db = _FakeDb()

    result = asyncio.run(
        router._persist_uploaded_analysis_source(
            tmp_path=str(sample),
            filename="upload.bin",
            content_type="application/octet-stream",
            uploaded_by="user-1",
            file_service=service,
        )
    )

    assert result["file_id"] == "file-123"
    assert result["temporary"] is False
    assert service.db.saved["file_id"] == "file-123"
    assert service.db.saved["original_filename"] == "upload.bin"
