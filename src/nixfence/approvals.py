"""Optional approval: a change waits until a second person agrees, and is only then staged.

A request keeps the exact hosts it was made for. If the group has changed since, it is not
carried out, because the second person would approve something else than was asked for.
"""
from __future__ import annotations

import json
import time

from .database import ACTOR, Database
from .remote import ChangeError

LIFETIME = 24 * 3600
_SETTING = "require_approval"


def required(db: Database) -> bool:
    return db.one("SELECT 1 FROM settings WHERE key=?", (_SETTING,)) is not None


def require(db: Database, wanted: bool) -> None:
    if wanted == required(db):
        return
    if wanted and not db.one("SELECT 1 FROM users WHERE role IN ('operator','administrator')"):
        raise ChangeError("Add a second user who is an operator or administrator first")
    if wanted:
        db.execute("INSERT OR REPLACE INTO settings (key,value) VALUES (?,'1')", (_SETTING,))
    else:
        db.execute("DELETE FROM settings WHERE key=?", (_SETTING,))
    db.audit("approval_required" if wanted else "approval_not_required")


def request(db: Database, user: dict, *, operation: dict, host_id: int, group_id: int | None = None) -> dict:
    hosts = _members(db, group_id) if group_id is not None else [host_id]
    if host_id not in hosts:
        raise ChangeError("The first host must be a member of the group")
    ident = db.execute(
        "INSERT INTO change_requests (created_at,requester_id,requested_by,host_id,group_id,host_ids,operation,status) "
        "VALUES (?,?,?,?,?,?,?,'waiting')",
        (int(time.time()), _identity(user), user["name"], host_id, group_id, json.dumps(hosts),
         json.dumps(operation, sort_keys=True)))
    db.audit("change_requested", host_id=host_id, detail={"request": ident, "hosts": hosts, **operation})
    return {"status": "awaiting_approval", "request_id": ident}


def listing(db: Database, user: dict) -> list[dict]:
    _expire(db)
    rows = db.rows("SELECT change_requests.*, host_groups.name AS group_name FROM change_requests "
                   "LEFT JOIN host_groups ON host_groups.id=group_id "
                   "ORDER BY change_requests.status='waiting' DESC, change_requests.id DESC LIMIT 50")
    return [{"own": row.pop("requester_id") == _identity(user), **row, "host_ids": json.loads(row["host_ids"]),
             "operation": json.loads(row["operation"])} for row in rows]


def approve(db: Database, user: dict, ident: int) -> dict:
    """Claim a request for this second person. The caller then carries it out."""
    row = _waiting(db, ident)
    if row["requester_id"] == _identity(user):
        raise ChangeError("Somebody else has to approve your request")
    if row["group_id"] is not None and _members(db, row["group_id"]) != json.loads(row["host_ids"]):
        _decide(db, row, "failed", "The group has changed since the request")
        raise ChangeError("The group has changed since the request; ask for the change again")
    _decide(db, row, "approved")
    return {**row, "operation": json.loads(row["operation"])}


def failed(db: Database, ident: int, reason: str) -> None:
    db.execute("UPDATE change_requests SET status='failed', detail=? WHERE id=?", (reason[:500], ident))


def reject(db: Database, user: dict, ident: int) -> None:
    row = _waiting(db, ident)
    _decide(db, row, "withdrawn" if row["requester_id"] == _identity(user) else "rejected")


def _identity(user: dict) -> int:
    # Ids of removed users are never used again. 0 is the built-in administrator.
    return user["user_id"] or 0


def _members(db: Database, group_id: int) -> list[int]:
    return [row["host_id"] for row in
            db.rows("SELECT host_id FROM group_members WHERE group_id=? ORDER BY host_id", (group_id,))]


def _expire(db: Database) -> None:
    db.execute("UPDATE change_requests SET status='expired' WHERE status='waiting' AND created_at<?",
               (int(time.time()) - LIFETIME,))


def _waiting(db: Database, ident: int) -> dict:
    _expire(db)
    row = db.one("SELECT * FROM change_requests WHERE id=?", (ident,))
    if not row:
        raise ChangeError("Request not found")
    if row["status"] != "waiting":
        raise ChangeError(f"This request is no longer waiting: {row['status']}")
    return row


def _decide(db: Database, row: dict, status: str, detail: str = "") -> None:
    with db.connect() as live:  # only one decision counts, even if two people click at once
        changed = live.execute("UPDATE change_requests SET status=?, decided_by=?, detail=? WHERE id=? AND status='waiting'",
                               (status, ACTOR.get(), detail, row["id"])).rowcount
    if not changed:
        raise ChangeError("Somebody else has just decided on this request")
    db.audit(f"request_{status}", host_id=row["host_id"],
             detail={"request": row["id"], "requested_by": row["requested_by"]})
