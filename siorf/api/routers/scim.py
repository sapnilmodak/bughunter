"""SCIM 2.0 (RFC 7643/7644) Users and Groups for identity-provider provisioning.

Authentication is a dedicated bearer token ("scim_..."), created and revoked by an
administrator and stored only as a SHA-256 hash. The token can see and change only
accounts it provisioned (metadata.auth_provider == "scim"): local accounts, including
administrators, are invisible to it. Group membership sets the platform role through
the existing IdP group mapping (/api/v1/campaigns identity group maps); "admin" is
granted only when that identity policy allows it. Deactivating, deleting or changing
the role of an account revokes its sessions.
"""

import hashlib
import json
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from siorf.api.auth.dependencies import require_role
from siorf.api.auth.identity_schema import ensure_schema
from siorf.api.auth.password import hash_password
from siorf.api.auth.provisioning import account_metadata, apply_mapped_role, mapped_role, revoke_sessions
from siorf.api.auth.rbac import Role
from siorf.api.dependencies import get_database

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
TOKEN_PREFIX = "scim_"
_MEDIA = "application/scim+json"
_FILTER = re.compile(r'^\s*([A-Za-z.]+)\s+eq\s+"([^"]*)"\s*$', re.IGNORECASE)
_MEMBER_PATH = re.compile(r'^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$', re.IGNORECASE)


class ScimError(Exception):
    def __init__(self, status_code: int, detail: str, scim_type: Optional[str] = None):
        super().__init__(detail)
        self.status_code, self.detail, self.scim_type = status_code, detail, scim_type


def _respond(body: Dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(content=body, status_code=status_code, media_type=_MEDIA)


class ScimRoute(APIRoute):
    """Errors in the SCIM format instead of the platform's error envelope."""

    def get_route_handler(self) -> Callable:
        handler = super().get_route_handler()

        async def wrapped(request: Request):
            try:
                return await handler(request)
            except ScimError as exc:
                body = {"schemas": [ERROR_SCHEMA], "detail": exc.detail, "status": str(exc.status_code)}
                if exc.scim_type:
                    body["scimType"] = exc.scim_type
                return _respond(body, exc.status_code)

        return wrapped


router = APIRouter(prefix="/api/v1/scim/v2", tags=["scim"], route_class=ScimRoute)
admin_router = APIRouter(prefix="/api/v1/identity/scim", tags=["identity"])


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def scim_actor(request: Request, db: Any = Depends(get_database)) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token.startswith(TOKEN_PREFIX):
        raise ScimError(401, "A SCIM bearer token is required")
    await ensure_schema(db)
    row = await db.fetchone(
        "SELECT token_id FROM identity_scim_tokens WHERE token_hash = ? AND revoked_at IS NULL", (_hash(token),)
    )
    if not row:
        raise ScimError(401, "Invalid or revoked SCIM token")
    await db.execute("UPDATE identity_scim_tokens SET last_used_at = ? WHERE token_id = ?",
                     (time.time(), row["token_id"]))
    return f"scim:{row['token_id']}"


async def _body(request: Request) -> Dict[str, Any]:
    raw = await request.body()
    if len(raw) > 1_000_000:
        raise ScimError(413, "Request body too large")
    try:
        body = json.loads(raw)
    except ValueError:
        raise ScimError(400, "Body must be JSON", "invalidSyntax")
    if not isinstance(body, dict):
        raise ScimError(400, "Body must be a JSON object", "invalidSyntax")
    return body


def _text(value: Any, field: str, limit: int = 256, required: bool = False) -> Optional[str]:
    if value is None or value == "":
        if required:
            raise ScimError(400, f"{field} is required", "invalidValue")
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise ScimError(400, f"{field} must be a string of at most {limit} characters", "invalidValue")
    return value.strip()


def _boolean(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):   # Entra ID sends "False"
        return value.lower() == "true"
    raise ScimError(400, "active must be a boolean", "invalidValue")


def _time(value: Any) -> str:
    return datetime.fromtimestamp(float(value or 0), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _meta(resource: str, row: Dict[str, Any], identifier: str) -> Dict[str, Any]:
    return {"resourceType": resource, "created": _time(row.get("created_at")),
            "lastModified": _time(row.get("updated_at")), "location": f"/api/v1/scim/v2/{resource}s/{identifier}"}


def _page(resources: List[Dict[str, Any]], start: int, count: int) -> JSONResponse:
    start, count = max(1, start), max(0, min(count, 200))
    page = resources[start - 1:start - 1 + count]
    return _respond({"schemas": [LIST_SCHEMA], "totalResults": len(resources), "startIndex": start,
                     "itemsPerPage": len(page), "Resources": page})


def _filter(expression: Optional[str], allowed: Dict[str, str]):
    if not expression:
        return None
    match = _FILTER.match(expression)
    if not match or match.group(1).lower() not in allowed:
        raise ScimError(400, f"Only '<attribute> eq \"value\"' on {', '.join(allowed.values())} is supported",
                        "invalidFilter")
    return allowed[match.group(1).lower()], match.group(2)


# --- Users ---------------------------------------------------------------------

async def _scim_users(db: Any) -> Dict[str, Dict[str, Any]]:
    rows = await db.fetchall("SELECT * FROM users ORDER BY created_at, user_id")
    users = {}
    for row in rows:
        row = dict(row)
        md = account_metadata(row)
        if md.get("auth_provider") == "scim" and not md.get("scim_deleted"):
            users[row["user_id"]] = row
    return users


async def _scim_user(db: Any, user_id: str) -> Dict[str, Any]:
    row = await db.fetchone("SELECT * FROM users WHERE user_id = ?", (user_id,))
    if row:
        md = account_metadata(dict(row))
        if md.get("auth_provider") == "scim" and not md.get("scim_deleted"):
            return dict(row)
    raise ScimError(404, "User not found")


async def _user_resource(db: Any, user: Dict[str, Any]) -> Dict[str, Any]:
    attributes = account_metadata(user).get("scim") or {}
    groups = await db.fetchall(
        "SELECT g.group_id, g.display_name FROM identity_scim_groups g "
        "JOIN identity_scim_group_members m ON m.group_id = g.group_id WHERE m.user_id = ?", (user["user_id"],)
    )
    resource = {"schemas": [USER_SCHEMA], "id": user["user_id"], "userName": user["username"],
                "active": bool(user.get("active")),
                "groups": [{"value": g["group_id"], "display": g["display_name"]} for g in groups],
                "meta": _meta("User", user, user["user_id"])}
    resource.update({k: v for k, v in attributes.items() if v is not None})
    return resource


def _user_attributes(body: Dict[str, Any]) -> Dict[str, Any]:
    name = body.get("name") if isinstance(body.get("name"), dict) else None
    emails = body.get("emails") if isinstance(body.get("emails"), list) else None
    return {
        "externalId": _text(body.get("externalId"), "externalId"),
        "displayName": _text(body.get("displayName"), "displayName"),
        "name": {str(k)[:64]: str(v)[:256] for k, v in list(name.items())[:10]} if name else None,
        "emails": [{"value": str(e.get("value", ""))[:256], "primary": bool(e.get("primary"))}
                   for e in emails[:10] if isinstance(e, dict)] if emails else None,
    }


async def _username_free(db: Any, username: str, user_id: Optional[str]) -> None:
    other = await db.fetchone("SELECT user_id FROM users WHERE LOWER(username) = LOWER(?)", (username,))
    if other and other["user_id"] != user_id:
        raise ScimError(409, "userName is already in use", "uniqueness")


async def _save_user(db: Any, actor: str, user: Dict[str, Any], username: str, active: bool,
                     attributes: Dict[str, Any]) -> Dict[str, Any]:
    await _username_free(db, username, user["user_id"])
    md = account_metadata(user)
    md["scim"] = attributes
    await db.execute(
        "UPDATE users SET username = ?, active = ?, metadata = ?, updated_at = ? WHERE user_id = ?",
        (username, 1 if active else 0, json.dumps(md), time.time(), user["user_id"]),
    )
    was_active = bool(user.get("active"))
    await db.add_audit(actor, "scim.user.updated",
                       {"user_id": user["user_id"], "username": username, "active": active})
    if was_active and not active:
        await db.add_audit(actor, "users.deactivated", {"user_id": user["user_id"]})
        await revoke_sessions(db, actor, user["user_id"], "deactivated by SCIM")
    elif username != user["username"]:
        await revoke_sessions(db, actor, user["user_id"], "username changed by SCIM")
    return await _scim_user(db, user["user_id"])


@router.get("/ServiceProviderConfig")
async def service_provider_config(actor: str = Depends(scim_actor)):
    unsupported = {"supported": False}
    return _respond({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True}, "bulk": {**unsupported, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200}, "changePassword": unsupported,
        "sort": unsupported, "etag": unsupported,
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token",
                                   "description": "Administrator-issued SCIM token"}],
    })


@router.get("/Users")
async def list_users(filter: Optional[str] = Query(None, max_length=512), startIndex: int = 1, count: int = 100,
                     actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    wanted = _filter(filter, {"username": "userName", "externalid": "externalId", "id": "id"})
    resources = [await _user_resource(db, u) for u in (await _scim_users(db)).values()]
    if wanted:
        attribute, value = wanted
        fold = str.lower if attribute == "userName" else str
        resources = [r for r in resources if fold(str(r.get(attribute, ""))) == fold(value)]
    return _page(resources, startIndex, count)


@router.get("/Users/{user_id}")
async def get_user(user_id: str, actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    return _respond(await _user_resource(db, await _scim_user(db, user_id)))


@router.post("/Users")
async def create_user(request: Request, actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    body = await _body(request)
    username = _text(body.get("userName"), "userName", 100, required=True)
    active = _boolean(body.get("active", True))
    attributes = _user_attributes(body)
    existing = await db.fetchone("SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username,))
    if existing:
        md = account_metadata(dict(existing))
        if not (md.get("auth_provider") == "scim" and md.get("scim_deleted")):
            raise ScimError(409, "userName is already in use", "uniqueness")
        # Re-provisioning an account SCIM deleted earlier: it starts again as a viewer.
        md = {"auth_provider": "scim"}
        await db.execute("UPDATE users SET metadata = ?, role = 'viewer' WHERE user_id = ?",
                         (json.dumps(md), existing["user_id"]))
        user = await _save_user(db, actor, await _scim_user(db, existing["user_id"]), username, active, attributes)
    else:
        user_id, now = f"scim_{uuid.uuid4().hex[:20]}", time.time()
        await db.execute(
            "INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) "
            "VALUES (?, ?, ?, 'viewer', ?, ?, ?, ?)",
            # An unusable password: these accounts sign in through the identity provider.
            (user_id, username, hash_password(secrets.token_urlsafe(32)), 1 if active else 0,
             json.dumps({"auth_provider": "scim", "scim": attributes}), now, now),
        )
        user = await _scim_user(db, user_id)
    await db.add_audit(actor, "scim.user.created", {"user_id": user["user_id"], "username": username})
    return _respond(await _user_resource(db, user), 201)


@router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request, actor: str = Depends(scim_actor),
                       db: Any = Depends(get_database)):
    user = await _scim_user(db, user_id)
    body = await _body(request)
    username = _text(body.get("userName"), "userName", 100, required=True)
    active = _boolean(body.get("active", True))
    user = await _save_user(db, actor, user, username, active, _user_attributes(body))
    return _respond(await _user_resource(db, user))


def _operations(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    operations = body.get("Operations")
    if not isinstance(operations, list) or not operations or len(operations) > 1000:
        raise ScimError(400, "Operations must be a non-empty list", "invalidSyntax")
    for op in operations:
        if not isinstance(op, dict) or str(op.get("op", "")).lower() not in ("add", "replace", "remove"):
            raise ScimError(400, "Each operation needs op add, replace or remove", "invalidSyntax")
    return operations


@router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request, actor: str = Depends(scim_actor),
                     db: Any = Depends(get_database)):
    user = await _scim_user(db, user_id)
    current = {"userName": user["username"], "active": bool(user.get("active")),
               **(account_metadata(user).get("scim") or {})}
    for op in _operations(await _body(request)):
        verb, path, value = op["op"].lower(), op.get("path"), op.get("value")
        if path:
            changes = {path: None if verb == "remove" else value}
        elif isinstance(value, dict) and verb != "remove":
            changes = value
        else:
            raise ScimError(400, "Operation needs a path or an object value", "invalidValue")
        for key, new in changes.items():
            root, _, sub = str(key).partition(".")
            if root == "name" and sub:
                current["name"] = {**(current.get("name") or {}), sub: new}
            elif root in ("userName", "active", "externalId", "displayName", "name", "emails") and not sub:
                current[root] = new
            # Other attributes are not stored.
    username = _text(current.get("userName"), "userName", 100, required=True)
    active = _boolean(current.get("active"))
    user = await _save_user(db, actor, user, username, active, _user_attributes(current))
    return _respond(await _user_resource(db, user))


@router.delete("/Users/{user_id}", status_code=204)
async def delete_user(user_id: str, actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    """Deprovision: the account is disabled and hidden from SCIM; its row stays for the audit trail."""
    user = await _scim_user(db, user_id)
    md = account_metadata(user)
    md["scim_deleted"] = True
    md.pop("idp_role", None)
    await db.execute("UPDATE users SET active = 0, role = 'viewer', metadata = ?, updated_at = ? WHERE user_id = ?",
                     (json.dumps(md), time.time(), user_id))
    await db.execute("DELETE FROM identity_scim_group_members WHERE user_id = ?", (user_id,))
    await db.add_audit(actor, "scim.user.deleted", {"user_id": user_id})
    await revoke_sessions(db, actor, user_id, "deprovisioned by SCIM")
    return Response(status_code=204)


# --- Groups ---------------------------------------------------------------------

async def sync_roles(db: Any, actor: str, user_ids: Optional[List[str]] = None) -> int:
    """Recompute the mapped role of SCIM users from their current groups."""
    users = await _scim_users(db)
    changed = 0
    for user_id in set(users if user_ids is None else user_ids):
        user = users.get(user_id)
        if not user:
            continue
        rows = await db.fetchall(
            "SELECT g.display_name FROM identity_scim_groups g JOIN identity_scim_group_members m "
            "ON m.group_id = g.group_id WHERE m.user_id = ?", (user_id,)
        )
        role = await mapped_role(db, [r["display_name"] for r in rows])
        if await apply_mapped_role(db, user, role, actor) != (user.get("role") or "viewer"):
            changed += 1
    return changed


async def _group(db: Any, group_id: str) -> Dict[str, Any]:
    row = await db.fetchone("SELECT * FROM identity_scim_groups WHERE group_id = ?", (group_id,))
    if not row:
        raise ScimError(404, "Group not found")
    return dict(row)


async def _members(db: Any, group_id: str) -> List[str]:
    rows = await db.fetchall("SELECT user_id FROM identity_scim_group_members WHERE group_id = ?", (group_id,))
    return [r["user_id"] for r in rows]


async def _group_resource(db: Any, group: Dict[str, Any], with_members: bool = True) -> Dict[str, Any]:
    resource = {"schemas": [GROUP_SCHEMA], "id": group["group_id"], "displayName": group["display_name"],
                "meta": _meta("Group", group, group["group_id"])}
    if group.get("external_id"):
        resource["externalId"] = group["external_id"]
    if with_members:
        resource["members"] = [{"value": user_id} for user_id in sorted(await _members(db, group["group_id"]))]
    return resource


async def _member_ids(db: Any, value: Any) -> List[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    users = await _scim_users(db)
    ids = []
    for item in items:
        user_id = item.get("value") if isinstance(item, dict) else None
        if user_id not in users:
            raise ScimError(400, "members must reference provisioned users", "invalidValue")
        ids.append(user_id)
    return ids


async def _group_name_free(db: Any, name: str, group_id: Optional[str]) -> None:
    other = await db.fetchone("SELECT group_id FROM identity_scim_groups WHERE display_name = ?", (name,))
    if other and other["group_id"] != group_id:
        raise ScimError(409, "displayName is already in use", "uniqueness")


async def _store_group(db: Any, actor: str, group: Dict[str, Any], name: str, external_id: Optional[str],
                       members: List[str]) -> Dict[str, Any]:
    group_id = group["group_id"]
    await _group_name_free(db, name, group_id)
    before = set(await _members(db, group_id))
    await db.execute("UPDATE identity_scim_groups SET display_name = ?, external_id = ?, updated_at = ? "
                     "WHERE group_id = ?", (name, external_id, time.time(), group_id))
    after = set(members)
    for user_id in before - after:
        await db.execute("DELETE FROM identity_scim_group_members WHERE group_id = ? AND user_id = ?",
                         (group_id, user_id))
    for user_id in after - before:
        await db.execute("INSERT INTO identity_scim_group_members (group_id, user_id) VALUES (?, ?)",
                         (group_id, user_id))
    await db.add_audit(actor, "scim.group.updated", {"group_id": group_id, "display_name": name,
                                                     "added": sorted(after - before),
                                                     "removed": sorted(before - after)})
    affected = before ^ after if name == group["display_name"] else before | after
    await sync_roles(db, actor, list(affected))
    return await _group(db, group_id)


@router.get("/Groups")
async def list_groups(filter: Optional[str] = Query(None, max_length=512), startIndex: int = 1, count: int = 100,
                      excludedAttributes: Optional[str] = None, actor: str = Depends(scim_actor),
                      db: Any = Depends(get_database)):
    wanted = _filter(filter, {"displayname": "displayName", "externalid": "externalId", "id": "id"})
    rows = await db.fetchall("SELECT * FROM identity_scim_groups ORDER BY created_at, group_id")
    with_members = "members" not in (excludedAttributes or "")
    resources = [await _group_resource(db, dict(r), with_members) for r in rows]
    if wanted:
        resources = [r for r in resources if str(r.get(wanted[0], "")) == wanted[1]]
    return _page(resources, startIndex, count)


@router.get("/Groups/{group_id}")
async def get_group(group_id: str, actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    return _respond(await _group_resource(db, await _group(db, group_id)))


@router.post("/Groups")
async def create_group(request: Request, actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    body = await _body(request)
    name = _text(body.get("displayName"), "displayName", required=True)
    external_id = _text(body.get("externalId"), "externalId")
    members = await _member_ids(db, body.get("members"))
    await _group_name_free(db, name, None)
    group_id, now = f"grp_{uuid.uuid4().hex[:20]}", time.time()
    await db.execute("INSERT INTO identity_scim_groups (group_id, display_name, external_id, created_at, updated_at) "
                     "VALUES (?, ?, ?, ?, ?)", (group_id, name, external_id, now, now))
    group = await _store_group(db, actor, await _group(db, group_id), name, external_id, members)
    return _respond(await _group_resource(db, group), 201)


@router.put("/Groups/{group_id}")
async def replace_group(group_id: str, request: Request, actor: str = Depends(scim_actor),
                        db: Any = Depends(get_database)):
    group = await _group(db, group_id)
    body = await _body(request)
    name = _text(body.get("displayName"), "displayName", required=True)
    members = await _member_ids(db, body.get("members"))
    group = await _store_group(db, actor, group, name, _text(body.get("externalId"), "externalId"), members)
    return _respond(await _group_resource(db, group))


@router.patch("/Groups/{group_id}")
async def patch_group(group_id: str, request: Request, actor: str = Depends(scim_actor),
                      db: Any = Depends(get_database)):
    group = await _group(db, group_id)
    name, external_id = group["display_name"], group.get("external_id")
    members = set(await _members(db, group_id))
    for op in _operations(await _body(request)):
        verb, path, value = op["op"].lower(), str(op.get("path") or ""), op.get("value")
        single = _MEMBER_PATH.match(path)
        if single and verb == "remove":
            members.discard(single.group(1))
        elif path == "members":
            if verb == "remove":
                # Without a value every member is removed.
                if value is None:
                    members.clear()
                else:
                    items = value if isinstance(value, list) else [value]
                    members -= {i.get("value") for i in items if isinstance(i, dict)}
            else:
                ids = set(await _member_ids(db, value))
                members = ids if verb == "replace" else members | ids
        elif path == "displayName" and verb != "remove":
            name = _text(value, "displayName", required=True)
        elif path == "externalId":
            external_id = None if verb == "remove" else _text(value, "externalId")
        elif not path and isinstance(value, dict) and verb != "remove":
            if "displayName" in value:
                name = _text(value["displayName"], "displayName", required=True)
            if "externalId" in value:
                external_id = _text(value["externalId"], "externalId")
            if "members" in value:
                ids = set(await _member_ids(db, value["members"]))
                members = ids if verb == "replace" else members | ids
        else:
            raise ScimError(400, f"Unsupported operation path: {path[:80]}", "invalidPath")
    group = await _store_group(db, actor, group, name, external_id, sorted(members))
    return _respond(await _group_resource(db, group))


@router.delete("/Groups/{group_id}", status_code=204)
async def delete_group(group_id: str, actor: str = Depends(scim_actor), db: Any = Depends(get_database)):
    await _group(db, group_id)
    members = await _members(db, group_id)
    await db.execute("DELETE FROM identity_scim_group_members WHERE group_id = ?", (group_id,))
    await db.execute("DELETE FROM identity_scim_groups WHERE group_id = ?", (group_id,))
    await db.add_audit(actor, "scim.group.deleted", {"group_id": group_id})
    await sync_roles(db, actor, members)
    return Response(status_code=204)


# --- administration (platform administrators, normal sign-in) -------------------------

class TokenCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)


@admin_router.get("/tokens")
async def list_tokens(current_user: Dict = Depends(require_role(Role.ADMIN)), db: Any = Depends(get_database)):
    await ensure_schema(db)
    rows = await db.fetchall("SELECT token_id, name, created_by, created_at, revoked_at, last_used_at "
                             "FROM identity_scim_tokens ORDER BY created_at DESC")
    return {"tokens": [dict(r) for r in rows], "base_path": "/api/v1/scim/v2"}


@admin_router.post("/tokens", status_code=201)
async def create_token(body: TokenCreate, current_user: Dict = Depends(require_role(Role.ADMIN)),
                       db: Any = Depends(get_database)):
    await ensure_schema(db)
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token_id = uuid.uuid4().hex[:16]
    await db.execute("INSERT INTO identity_scim_tokens (token_id, name, token_hash, created_by, created_at) "
                     "VALUES (?, ?, ?, ?, ?)",
                     (token_id, body.name, _hash(token), current_user["user_id"], time.time()))
    await db.add_audit(current_user["user_id"], "scim.token.created", {"token_id": token_id, "name": body.name})
    return {"token_id": token_id, "name": body.name, "token": token,
            "warning": "Store this token securely. It will not be shown again."}


@admin_router.delete("/tokens/{token_id}")
async def revoke_token(token_id: str, current_user: Dict = Depends(require_role(Role.ADMIN)),
                       db: Any = Depends(get_database)):
    await ensure_schema(db)
    result = await db.execute("UPDATE identity_scim_tokens SET revoked_at = ? WHERE token_id = ? "
                              "AND revoked_at IS NULL", (time.time(), token_id))
    if not result.rowcount:
        raise HTTPException(status_code=404, detail="Active SCIM token not found")
    await db.add_audit(current_user["user_id"], "scim.token.revoked", {"token_id": token_id})
    return {"token_id": token_id, "revoked": True}


@admin_router.post("/resync")
async def resync_roles(current_user: Dict = Depends(require_role(Role.ADMIN)), db: Any = Depends(get_database)):
    """Apply the current group mappings to all SCIM users (after a mapping was edited)."""
    await ensure_schema(db)
    return {"roles_changed": await sync_roles(db, current_user["user_id"])}
