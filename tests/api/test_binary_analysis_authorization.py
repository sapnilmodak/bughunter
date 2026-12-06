"""
Ownership authorization for binary-analysis by-ID endpoints.

binary_analyses rows have no owner column historically, so routes were only
gated by role-level permission (SCANS_READ/CREATE), letting any operator
read/compare/clone another user's uploaded binary by guessing/enumerating
its analysis_id. `_authorize_analysis_owner` closes that for rows that do
carry an `uploaded_by` (every analysis created from now on, via the
`/analyze` upload and `/clone` endpoints, which now set it).

Regression coverage for two call sites that fetched a row but never checked
ownership on it: `compare_analyses` (POST /{id}/compare) and `clone_analysis`
(POST /{id}/clone, which also failed to stamp `uploaded_by` on the new row,
leaving every clone permanently unowned).
"""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers.binary_analysis import (
    _authorize_analysis_owner,
    clone_analysis,
    compare_analyses,
    publish_static_evidence,
)


def _analysis(owner, **overrides):
    base = {
        "analysis_id": "a1",
        "file_path": "bin.exe",
        "file_hash": "deadbeef",
        "analysis_type": "comprehensive",
        "results": {},
        "progress": {},
        "uploaded_by": owner,
    }
    base.update(overrides)
    return base


def _user(user_id, role="operator"):
    return {"user_id": user_id, "role": role, "permissions": []}


@pytest.mark.asyncio
async def test_static_evidence_projects_only_authorized_stored_metadata():
    import hashlib
    import json

    user = _user("owner-user")
    analysis = _analysis("owner-user", status="completed", file_hash="A" * 64, results={
        "binary_info": {"architecture": "x86-64", "format": "elf"},
        "static_results": {"instructions": ["sentinel"]},
    })
    database = SimpleNamespace(fetchone=AsyncMock(return_value={"workspace_id": "w1"}))
    binary_service = SimpleNamespace(
        get_analysis=AsyncMock(return_value=analysis),
        _effective_file_size_from_results=lambda results: 128,
    )
    evidence = SimpleNamespace(store_artifact=AsyncMock(return_value={"artifact_id": "evidence-1"}))
    with pytest.raises(HTTPException) as exc:
        await publish_static_evidence("a1", "w1", _user("other-user"), database, evidence, "correlation", binary_service)
    assert exc.value.status_code == 403
    evidence.store_artifact.assert_not_called()

    result = await publish_static_evidence("a1", "w1", user, database, evidence, "correlation", binary_service)
    data = evidence.store_artifact.await_args.args[4]
    assert json.loads(data) == result["summary"]
    assert result["summary"]["source_sha256"] == "a" * 64
    assert result["summary"]["architecture"] == "x86-64"
    assert b"sentinel" not in data
    assert result["sha256"] == hashlib.sha256(data).hexdigest()

    database.fetchone.return_value = None
    with pytest.raises(HTTPException) as exc:
        await publish_static_evidence("a1", "w2", user, database, evidence, "correlation", binary_service)
    assert exc.value.status_code == 403


# ---- _authorize_analysis_owner (pure helper) --------------------------------


def test_authorize_blocks_non_owner():
    with pytest.raises(HTTPException) as exc:
        _authorize_analysis_owner(_analysis("owner-user"), _user("other-user"))
    assert exc.value.status_code == 403


def test_authorize_allows_owner():
    _authorize_analysis_owner(_analysis("owner-user"), _user("owner-user"))


def test_authorize_allows_admin_override():
    _authorize_analysis_owner(_analysis("owner-user"), _user("admin-user", role="admin"))


def test_authorize_allows_legacy_rows_with_no_owner():
    # Rows saved before `uploaded_by` existed can't be retroactively attributed.
    _authorize_analysis_owner(_analysis(None), _user("anyone"))


# ---- compare_analyses: must call the owner check on BOTH sides --------------


@pytest.mark.asyncio
async def test_compare_blocks_when_first_analysis_not_owned():
    service = SimpleNamespace(
        get_analysis=AsyncMock(side_effect=[_analysis("owner-user"), _analysis("owner-user", analysis_id="a2")])
    )
    with pytest.raises(HTTPException) as exc:
        await compare_analyses(
            analysis_id="a1",
            compare_with_id="a2",
            analysis_service=service,
            current_user=_user("other-user"),
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_compare_blocks_when_second_analysis_not_owned():
    # First analysis belongs to the caller, second does not — must still be blocked.
    service = SimpleNamespace(
        get_analysis=AsyncMock(
            side_effect=[_analysis("caller", analysis_id="a1"), _analysis("someone-else", analysis_id="a2")]
        )
    )
    with pytest.raises(HTTPException) as exc:
        await compare_analyses(
            analysis_id="a1",
            compare_with_id="a2",
            analysis_service=service,
            current_user=_user("caller"),
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_compare_allows_same_owner():
    service = SimpleNamespace(
        get_analysis=AsyncMock(
            side_effect=[_analysis("caller", analysis_id="a1"), _analysis("caller", analysis_id="a2")]
        )
    )
    result = await compare_analyses(
        analysis_id="a1", compare_with_id="a2", analysis_service=service, current_user=_user("caller")
    )
    assert result["analysis_id_1"] == "a1"
    assert result["analysis_id_2"] == "a2"


@pytest.mark.asyncio
async def test_compare_allows_admin_across_owners():
    service = SimpleNamespace(
        get_analysis=AsyncMock(
            side_effect=[_analysis("user-a", analysis_id="a1"), _analysis("user-b", analysis_id="a2")]
        )
    )
    result = await compare_analyses(
        analysis_id="a1", compare_with_id="a2", analysis_service=service, current_user=_user("admin-user", role="admin")
    )
    assert result["analysis_id_1"] == "a1"


# ---- clone_analysis: must check the source AND stamp the new owner ---------


@pytest.mark.asyncio
async def test_clone_blocks_non_owner():
    service = SimpleNamespace(
        get_analysis=AsyncMock(return_value=_analysis("owner-user")),
        _normalize_results_file_size=lambda r: r,
    )
    with pytest.raises(HTTPException) as exc:
        await clone_analysis(analysis_id="a1", analysis_service=service, current_user=_user("other-user"))
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_clone_stamps_new_owner_as_the_cloning_user():
    service = SimpleNamespace(
        get_analysis=AsyncMock(return_value=_analysis("owner-user")),
        save_analysis=AsyncMock(return_value=None),
        _normalize_results_file_size=lambda r: r,
    )
    await clone_analysis(analysis_id="a1", analysis_service=service, current_user=_user("owner-user"))

    service.save_analysis.assert_awaited_once()
    assert service.save_analysis.await_args.kwargs["uploaded_by"] == "owner-user"
