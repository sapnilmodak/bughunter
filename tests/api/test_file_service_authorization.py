from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.services.file_service import FileService


@pytest.mark.asyncio
async def test_get_file_blocks_non_owner_reads():
    db = SimpleNamespace(
        get_file_metadata=AsyncMock(
            return_value={
                "file_id": "file-1",
                "original_filename": "report.pdf",
                "content_type": "application/pdf",
                "uploaded_by": "owner-user",
            }
        )
    )
    service = FileService(db)
    service.file_storage = SimpleNamespace(get_file=AsyncMock(return_value=b"secret report"))

    with pytest.raises(HTTPException) as exc_info:
        await service.get_file("file-1", user_id="other-user")

    assert exc_info.value.status_code == 403
    service.file_storage.get_file.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_file_allows_owner_reads():
    db = SimpleNamespace(
        get_file_metadata=AsyncMock(
            return_value={
                "file_id": "file-1",
                "original_filename": "report.pdf",
                "content_type": "application/pdf",
                "uploaded_by": "owner-user",
            }
        )
    )
    service = FileService(db)
    service.file_storage = SimpleNamespace(get_file=AsyncMock(return_value=b"owned report"))

    content, metadata = await service.get_file("file-1", user_id="owner-user")

    assert content == b"owned report"
    assert metadata["uploaded_by"] == "owner-user"


@pytest.mark.asyncio
async def test_get_file_allows_internal_bypass_when_user_already_checked_upstream():
    db = SimpleNamespace(
        get_file_metadata=AsyncMock(
            return_value={
                "file_id": "file-1",
                "original_filename": "binary.exe",
                "content_type": "application/octet-stream",
                "uploaded_by": "owner-user",
            }
        )
    )
    service = FileService(db)
    service.file_storage = SimpleNamespace(get_file=AsyncMock(return_value=b"\x00\x01"))

    content, _ = await service.get_file("file-1", user_id=None)

    assert content == b"\x00\x01"

