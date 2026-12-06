"""Give a workspace to records created before tenant isolation (``tenant_workspace_id`` is NULL).

Who may assign an unassigned record into workspace W (W already membership-checked):

* a platform administrator: any record, several per request;
* its recorded creator (a member of W);
* an owner/admin of W, when the creator belongs to W and to no other workspace AND has created
  at least one covered record in W themselves. Membership alone proves nothing: an invite needs no
  consent. Records placed in W by this flow (named in a ``tenant.assign`` audit entry) do not count.

A record with no recorded creator is for platform administrators only (SAST, SCA, secrets,
container, CSPM and code-audit records never recorded one). Non-administrators also
need the write permission of the record's type; API keys may never assign. A record that has a
workspace is never moved.

SaaS intakes, and the SSDLC workspaces, discovery jobs and threat models that link them, must
share a workspace. While an intake is unassigned the whole linked group moves together (the
caller must be allowed to assign every record in it); once it belongs to W, its remaining
unassigned dependents may be assigned to W one at a time. Any other combination is refused.
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from siorf.api.auth.rbac import Permission, check_permission
from siorf.api.services.code_audit_service import CodeAuditService
from siorf.api.services.container_service import ContainerService
from siorf.api.services.cspm_service import CSPMService
from siorf.api.services.mobile_service import MobileService
from siorf.api.services.network_discovery_service import NetworkDiscoveryService
from siorf.api.services.saas_intake_discovery_service import SaaSIntakeDiscoveryService
from siorf.api.services.saas_intake_service import SaaSIntakeService
from siorf.api.services.saas_threat_model_service import SaaSThreatModelService
from siorf.api.services.sast_service import SASTService
from siorf.api.services.sca_service import SCAService
from siorf.api.services.secrets_service import SecretsService
from siorf.api.services.ssdlc_service import SSDLCService
from siorf.platform_audit.service import PlatformAuditService
from siorf.storage.exec_result import ExecuteResult
from siorf.storage.postgres import PostgreSQLDatabase


class RecordType(NamedTuple):
    table: str
    key: str
    creator: str  # SQL expression
    name: str  # SQL expression
    intake: Optional[str]  # column linking a SaaS intake
    permission: Permission
    tenant: str = "tenant_workspace_id"


# Every identifier interpolated into SQL below comes from this table.
TYPES: Dict[str, RecordType] = {
    "intake": RecordType("saas_intake_profiles", "intake_id", "created_by", "name", None, Permission.SAAS_INTAKE_UPDATE),
    "ssdlc": RecordType("ssdlc_workspaces", "workspace_id", "created_by", "name", "intake_id", Permission.SSDLC_WRITE),
    "discovery_job": RecordType("saas_intake_discovery_jobs", "job_id", "created_by", "source_ref", "intake_id", Permission.SAAS_INTAKE_DISCOVERY_APPLY),
    "threat_model": RecordType("saas_threat_models", "model_id", "created_by", "name", "intake_id", Permission.SAAS_THREAT_MODEL_CREATE),
    "mobile_scan": RecordType("mobile_scans", "scan_id", "owner_id", "file_path", None, Permission.MOBILE_CREATE),
    # Stored code scans record no creator.
    "sast_scan": RecordType("sast_scans", "scan_id", "NULL", "file_path", None, Permission.SAST_CREATE),
    "sca_scan": RecordType("sca_scans", "scan_id", "NULL", "file_path", None, Permission.SCA_CREATE),
    "secrets_scan": RecordType("secrets_scans", "scan_id", "NULL", "file_path", None, Permission.SECRETS_CREATE),
    "container_scan": RecordType("container_scans", "scan_id", "NULL", "file_path", None, Permission.CONTAINER_CREATE),
    "cspm_scan": RecordType("cspm_scans", "scan_id", "NULL", "file_path", None, Permission.CSPM_CREATE),
    "code_audit": RecordType("code_audits", "audit_id", "NULL", "file_path", None, Permission.CODE_AUDIT_CREATE),
    "network_discovery": RecordType("network_discovery_scans", "scan_id", "created_by", "target", None,
                                    Permission.NETWORK_DISCOVERY_CREATE),
    "platform_audit": RecordType("pa_runs", "run_id", "created_by", "scope_root", None,
                                 Permission.PLATFORM_AUDIT_RUN, "workspace_id"),
}
# Same set as WORKSPACE_MANAGE_ROLES in the workspaces router.
MANAGE_ROLES = {"owner", "admin"}
# Stored when the creating request had no identity.
_NO_CREATOR = {"", "unknown"}
LIST_LIMIT = 500

Ref = Tuple[str, str]  # (record type, record id)


class AssignmentError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


class _Tx:
    """Reads and writes on the connection that holds the transaction (SQLite and PostgreSQL)."""

    def __init__(self, db: Any, conn: Any):
        self.db, self.conn = db, conn

    async def fetchall(self, query: str, params: tuple = ()) -> List[Dict[str, Any]]:
        if self.conn is None:
            return [dict(row) for row in await self.db.fetchall(query, params)]
        return [dict(row) for row in await self.conn.fetch(self.db._convert_query(query), *params)]

    async def execute(self, query: str, params: tuple = ()) -> int:
        if self.conn is None:
            return (await self.db.execute(query, params)).rowcount
        return ExecuteResult.from_status(await self.conn.execute(self.db._convert_query(query), *params)).rowcount


class TenantAssignmentService:
    def __init__(self, db: Any):
        self.db = db
        self._ready_done = False

    async def _ready(self) -> None:
        if self._ready_done:
            return
        await SaaSIntakeService(self.db)._ensure_table_exists()
        await SSDLCService(self.db)._ready()
        await SaaSIntakeDiscoveryService(self.db)._ensure_table_exists()
        await SaaSThreatModelService(self.db)._ensure_table_exists()
        await MobileService(self.db)._ensure_table_exists()
        await NetworkDiscoveryService(self.db)._ensure_table_exists()
        await PlatformAuditService(self.db).ensure_schema()
        for service in (SASTService, SCAService, SecretsService, ContainerService, CSPMService, CodeAuditService):
            await service(self.db)._ensure_table_exists()
        self._ready_done = True

    @asynccontextmanager
    async def _transaction(self):
        if isinstance(self.db, PostgreSQLDatabase):
            async with self.db.transaction() as conn:
                yield _Tx(self.db, conn)
        else:
            async with self.db.transaction(immediate=True):
                yield _Tx(self.db, None)

    @staticmethod
    def _require_person(user: Dict[str, Any]) -> None:
        if user.get("api_key_id") or str(user.get("role", "")).lower() == "api_key":
            raise AssignmentError(403, "API keys cannot assign records to a workspace")
        if not user.get("user_id"):
            raise AssignmentError(403, "Assigning records needs an identified user")

    async def _rows(self, tx: _Tx, kind: str, where: str, params: tuple) -> List[Dict[str, Any]]:
        t = TYPES[kind]
        intake = t.intake or "NULL"
        rows = await tx.fetchall(
            f"SELECT {t.key} AS id, {t.creator} AS creator, {t.name} AS name, {intake} AS intake_id, "
            f"created_at, {t.tenant} AS tenant FROM {t.table} WHERE {where}",
            params,
        )
        return [{**row, "type": kind} for row in rows]

    async def _native_creators(self, tx: _Tx, workspace_id: str) -> set:
        """Users who created a record in the workspace themselves (not through the assign flow)."""
        assigned = set()
        for row in await tx.fetchall("SELECT detail FROM audits WHERE action = ?", ("tenant.assign",)):
            detail = row["detail"] if isinstance(row["detail"], dict) else json.loads(row["detail"])
            assigned.add((detail["record_type"], detail["record_id"]))
        creators = set()
        for kind in TYPES:
            for record in await self._rows(tx, kind, f"{TYPES[kind].tenant} = ?", (workspace_id,)):
                if (kind, record["id"]) not in assigned:
                    creators.add(str(record["creator"] or ""))
        return creators - _NO_CREATOR

    async def _policy(self, tx: _Tx, user: Dict[str, Any], workspace_id: str):
        """-> (rule, unproven).

        ``rule(record)`` names what lets ``user`` assign it into ``workspace_id``, or is None.
        ``unproven(record)``: a workspace manager is refused only because the creator has not
        used the workspace.
        """
        if str(user.get("role", "")).lower() == "admin":
            return (lambda record: "platform_admin"), (lambda record: False)
        me = str(user["user_id"])
        memberships: Dict[str, set] = {}
        my_role = ""
        for row in await tx.fetchall("SELECT workspace_id, user_id, role FROM workspace_members"):
            memberships.setdefault(str(row["user_id"]), set()).add(row["workspace_id"])
            if row["workspace_id"] == workspace_id and str(row["user_id"]) == me:
                my_role = str(row["role"] or "").lower()
        if workspace_id not in memberships.get(me, set()):
            raise AssignmentError(403, "Not a member of this workspace")
        permissions = user.get("permissions", [])
        active = await self._native_creators(tx, workspace_id) if my_role in MANAGE_ROLES else set()

        def permitted(record: Dict[str, Any]) -> bool:
            return (str(record["creator"] or "") not in _NO_CREATOR
                    and check_permission(permissions, TYPES[record["type"]].permission))

        def manages(record: Dict[str, Any]) -> bool:
            return my_role in MANAGE_ROLES and memberships.get(str(record["creator"])) == {workspace_id}

        def rule(record: Dict[str, Any]) -> Optional[str]:
            if not permitted(record):
                return None
            if str(record["creator"]) == me:
                return "creator"
            if manages(record) and str(record["creator"]) in active:
                return "workspace_manager"
            return None

        def unproven(record: Dict[str, Any]) -> bool:
            return rule(record) is None and permitted(record) and manages(record)

        return rule, unproven

    @staticmethod
    def _group(record: Dict[str, Any], intake: Optional[Dict[str, Any]],
               dependents: List[Dict[str, Any]], workspace_id: str) -> List[Dict[str, Any]]:
        """The unassigned records that must move with ``record``; 409 when they cannot agree."""
        mismatch = AssignmentError(409, "Linked records belong to a different workspace")
        if intake is None:  # no link, or the linked intake no longer exists
            return [record]
        if intake["tenant"]:
            if record["type"] != "intake" and intake["tenant"] != workspace_id:
                raise mismatch
            return [record]
        members = [intake, *dependents]
        if any(m["tenant"] and m["tenant"] != workspace_id for m in members):
            raise mismatch
        return [m for m in members if not m["tenant"]]

    async def _linked_group(self, tx: _Tx, record: Dict[str, Any], workspace_id: str) -> List[Dict[str, Any]]:
        intake_id = record["id"] if record["type"] == "intake" else record["intake_id"]
        if not intake_id:
            return [record]
        found = await self._rows(tx, "intake", "intake_id = ?", (intake_id,))
        dependents: List[Dict[str, Any]] = []
        for kind, t in TYPES.items():
            if t.intake:
                dependents += await self._rows(tx, kind, f"{t.intake} = ?", (intake_id,))
        return self._group(record, found[0] if found else None, dependents, workspace_id)

    async def unassigned(self, user: Dict[str, Any], workspace_id: str) -> Dict[str, Any]:
        """The unassigned records ``user`` may assign into ``workspace_id``."""
        self._require_person(user)
        await self._ready()
        tx = _Tx(self.db, None)  # plain reads, no transaction
        rule, _ = await self._policy(tx, user, workspace_id)
        pending: List[Dict[str, Any]] = []
        for kind in TYPES:
            pending += await self._rows(tx, kind, f"{TYPES[kind].tenant} IS NULL", ())
        intakes = {r["id"]: r for r in pending if r["type"] == "intake"}
        # Assigned intakes and dependents that an unassigned record links to.
        for row in await self._rows(tx, "intake", f"{TYPES['intake'].tenant} IS NOT NULL", ()):
            intakes[row["id"]] = row
        dependents: Dict[str, List[Dict[str, Any]]] = {}
        for kind, t in TYPES.items():
            if t.intake:
                for row in await self._rows(tx, kind, f"{t.intake} IS NOT NULL", ()):
                    dependents.setdefault(row["intake_id"], []).append(row)
        records = []
        for record in sorted(pending, key=lambda r: (-(r["created_at"] or 0), r["type"], r["id"])):
            intake_id = record["id"] if record["type"] == "intake" else record["intake_id"]
            try:
                group = self._group(record, intakes.get(intake_id), dependents.get(intake_id, []), workspace_id)
            except AssignmentError:
                continue
            if not rule(record) or not all(rule(member) for member in group):
                continue
            name = str(record["name"] or "")
            if record["type"] == "mobile_scan":
                name = os.path.basename(name.replace("\\", "/"))  # never expose a server path
            records.append({
                "type": record["type"], "id": record["id"], "name": name or record["id"],
                "created_by": record["creator"], "created_at": record["created_at"],
                "linked": [{"type": m["type"], "id": m["id"]} for m in group
                           if (m["type"], m["id"]) != (record["type"], record["id"])],
            })
        return {
            "workspace_id": workspace_id,
            "bulk_allowed": str(user.get("role", "")).lower() == "admin",
            "total": len(records),
            "records": records[:LIST_LIMIT],
        }

    async def assign(self, user: Dict[str, Any], workspace_id: str, items: List[Ref]) -> Dict[str, Any]:
        """Assign ``items`` and the records linked to them. All of it happens, or none of it."""
        self._require_person(user)
        is_admin = str(user.get("role", "")).lower() == "admin"
        items = list(dict.fromkeys(items))
        if not items:
            raise AssignmentError(422, "Name at least one record")
        if len(items) > 1 and not is_admin:
            raise AssignmentError(403, "Only a platform administrator can assign several records at once")
        await self._ready()
        done: Dict[Ref, Dict[str, Any]] = {}
        async with self._transaction() as tx:
            if not await tx.fetchall("SELECT workspace_id FROM workspaces WHERE workspace_id = ?", (workspace_id,)):
                raise AssignmentError(404, "Workspace not found")
            rule, unproven = await self._policy(tx, user, workspace_id)
            not_found = AssignmentError(404, "Record not found, or you may not assign it")
            for kind, record_id in items:
                if (kind, record_id) in done:  # already moved with an earlier item's group
                    continue
                if kind not in TYPES:
                    raise AssignmentError(422, f"Unknown record type: {kind}")
                found = await self._rows(tx, kind, f"{TYPES[kind].key} = ?", (record_id,))
                if not found:
                    raise not_found
                record = found[0]
                if record["tenant"]:
                    # Do not tell an outsider that a record exists in another workspace.
                    if is_admin or record["tenant"] == workspace_id:
                        raise AssignmentError(409, "Record already belongs to a workspace; it cannot be reassigned")
                    raise not_found
                if unproven(record):
                    raise AssignmentError(403, "The record's creator has not created anything in this workspace "
                                               "yet; they can assign it themselves, or ask a platform administrator")
                if not rule(record):
                    raise not_found
                group = await self._linked_group(tx, record, workspace_id)
                if not all(rule(member) for member in group):
                    raise AssignmentError(403, "This record is linked to records you may not assign; "
                                               "ask a platform administrator")
                for member in group:
                    ref = (member["type"], member["id"])
                    if ref in done:
                        continue
                    t = TYPES[member["type"]]
                    changed = await tx.execute(
                        f"UPDATE {t.table} SET {t.tenant} = ? WHERE {t.key} = ? AND {t.tenant} IS NULL",
                        (workspace_id, member["id"]),
                    )
                    if changed != 1:
                        raise AssignmentError(409, "A record was changed by someone else; nothing was assigned")
                    done[ref] = {"record_type": member["type"], "record_id": member["id"],
                                 "tenant_workspace_id": workspace_id, "previous_tenant_workspace_id": None,
                                 "creator": member["creator"], "rule": rule(member),
                                 "requested_record": {"type": kind, "id": record_id}}
            # Written before the commit: an assignment that cannot be audited is rolled back.
            for detail in done.values():
                await self.db.add_audit(str(user["user_id"]), "tenant.assign", detail)
        return {"workspace_id": workspace_id,
                "assigned": [{"type": kind, "id": record_id} for kind, record_id in done]}


_service: Optional[TenantAssignmentService] = None


async def get_tenant_assignment_service() -> TenantAssignmentService:
    global _service
    if _service is None:
        from siorf.api.dependencies import get_database

        _service = TenantAssignmentService(await get_database())
    return _service
