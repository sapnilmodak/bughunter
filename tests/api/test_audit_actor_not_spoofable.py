from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from siorf.api.routers import users as users_router
from siorf.api.routers import settings as settings_router


def _fake_request(headers=None):
    return SimpleNamespace(headers=headers or {})


@pytest.mark.asyncio
async def test_create_user_ignores_spoofed_x_actor_header():
    """Regression test: create_user/update_user/delete_user previously did
    `request.headers.get("X-Actor", current_user["user_id"])`, letting any
    caller with USERS_CREATE/UPDATE/DELETE permission set an arbitrary
    X-Actor header to spoof who an audit-log entry is attributed to. The
    actor must always come from the authenticated session."""
    fake_service = SimpleNamespace(create_user=AsyncMock(return_value={"user_id": "new-user"}))
    request = _fake_request(headers={"X-Actor": "someone-else-entirely"})
    current_user = {"user_id": "real-caller", "role": "admin"}

    await users_router.create_user(
        payload=MagicMock(),
        request=request,
        current_user=current_user,
        user_service=fake_service,
    )

    _, kwargs = fake_service.create_user.call_args
    assert kwargs["actor"] == "real-caller"
    assert kwargs["actor"] != "someone-else-entirely"


@pytest.mark.asyncio
async def test_update_user_ignores_spoofed_x_actor_header():
    fake_service = SimpleNamespace(update_user=AsyncMock(return_value={"user_id": "u1"}))
    request = _fake_request(headers={"X-Actor": "spoofed"})
    current_user = {"user_id": "real-caller", "role": "admin"}

    await users_router.update_user(
        user_id="u1",
        payload=MagicMock(),
        request=request,
        current_user=current_user,
        user_service=fake_service,
    )

    _, kwargs = fake_service.update_user.call_args
    assert kwargs["actor"] == "real-caller"


@pytest.mark.asyncio
async def test_delete_user_ignores_spoofed_x_actor_header():
    fake_service = SimpleNamespace(delete_user=AsyncMock(return_value={"deleted": True}))
    request = _fake_request(headers={"X-Actor": "spoofed"})
    current_user = {"user_id": "real-caller", "role": "admin"}

    await users_router.delete_user(
        user_id="u1",
        request=request,
        current_user=current_user,
        user_service=fake_service,
    )

    _, kwargs = fake_service.delete_user.call_args
    assert kwargs["actor"] == "real-caller"


@pytest.mark.asyncio
async def test_update_settings_ignores_spoofed_x_actor_header():
    fake_service = SimpleNamespace(update_settings=AsyncMock(return_value={"updated": True}))
    request = _fake_request(headers={"X-Actor": "spoofed"})
    current_user = {"user_id": "real-caller", "role": "admin"}

    await settings_router.update_settings(
        payload=MagicMock(),
        request=request,
        current_user=current_user,
        settings_service=fake_service,
    )

    _, kwargs = fake_service.update_settings.call_args
    assert kwargs["actor"] == "real-caller"
