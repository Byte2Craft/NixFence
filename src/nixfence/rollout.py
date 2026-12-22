"""Apply one change to a group of hosts, one host at a time.

The first host is the canary: the administrator checks it and confirms the change there.
Every following host is staged and then confirmed over a new SSH connection, which proves
that the host is still reachable. The first failure stops the rollout and leaves that host
to its own rollback timer. One request handles one host, so nothing runs unattended.
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable

from .database import Database
from .remote import ALREADY_SET, ChangeError, RemoteError, confirm_change, stage_change
from .ssh import SSH, Host

_CLAIM_SECONDS = 420  # longer than staging and confirming one host can take
Connect = Callable[[int], tuple[Host, SSH]]


def start(db: Database, connect: Connect, *, group: dict, canary: int, kind: str, target: dict,
          desired: bool, seconds: int) -> dict:
    members = [row["host_id"] for row in db.rows(
        "SELECT host_id FROM group_members JOIN hosts ON hosts.id=host_id WHERE group_id=? ORDER BY hosts.name",
        (group["id"],))]
    if canary not in members:
        raise ChangeError("The first host must be a member of the group")
    for host_id in members:
        if db.unresolved(host_id):
            raise ChangeError("Confirm or revert every open change on the hosts of this group first")
    order = [canary] + [host_id for host_id in members if host_id != canary]
    with db.connect() as live:
        live.execute("BEGIN IMMEDIATE")
        if live.execute("SELECT 1 FROM rollouts WHERE status='active'").fetchone():
            raise ChangeError("Finish or cancel the current rollout first")
        ident = live.execute(
            "INSERT INTO rollouts (created_at,group_name,kind,target,desired,seconds,status) VALUES (?,?,?,?,?,?,'active')",
            (int(time.time()), group["name"], kind, json.dumps(target, sort_keys=True),
             "on" if desired else "off", seconds)).lastrowid
        live.executemany("INSERT INTO rollout_hosts (rollout_id,host_id,position,status) VALUES (?,?,?,'waiting')",
                         [(ident, host_id, position) for position, host_id in enumerate(order)])
    db.audit("rollout_started", detail={"rollout": ident, "group": group["name"], "kind": kind, "target": target,
                                        "desired": "on" if desired else "off", "hosts": order})
    # A host that already has the requested state proves nothing, so the next one becomes the canary.
    while view(db, ident)["phase"] == "ready" and not _has(db, ident, "staged"):
        _run_next(db, connect, ident, canary=True)
    return view(db, ident)


def advance(db: Database, connect: Connect, ident: int) -> dict:
    """Change the next host, if the canary was confirmed."""
    state = view(db, ident)
    if state["phase"] == "canary":
        raise ChangeError("Check the first host, then confirm its change")
    if state["phase"] == "busy":
        raise ChangeError("A host is being changed right now")
    if state["phase"] != "ready":
        raise ChangeError("This rollout has ended")
    _run_next(db, connect, ident, canary=False)
    return view(db, ident)


def cancel(db: Database, ident: int) -> dict:
    if view(db, ident)["phase"] in ("canary", "ready"):
        _end(db, ident, "cancelled")
    return view(db, ident)


def view(db: Database, ident: int) -> dict:
    """The rollout with its phase: canary, ready, busy, done, stopped or cancelled."""
    row = db.one("SELECT * FROM rollouts WHERE id=?", (ident,))
    if not row:
        raise ChangeError("Rollout not found")
    if row["status"] == "active":
        _sync(db, ident)
        row = db.one("SELECT * FROM rollouts WHERE id=?", (ident,))
    hosts = _hosts(db, ident)
    phase = row["status"]
    if phase == "active":
        states = {host["status"] for host in hosts}
        phase = "busy" if "running" in states else "canary" if "staged" in states else "ready"
    return {**{key: row[key] for key in ("id", "created_at", "group_name", "kind", "target", "desired")},
            "phase": phase, "hosts": hosts}


def _hosts(db: Database, ident: int) -> list[dict]:
    return db.rows("SELECT host_id,name,rollout_hosts.status,operation_id,detail,claimed_at FROM rollout_hosts "
                   "JOIN hosts ON hosts.id=host_id WHERE rollout_id=? ORDER BY position", (ident,))


def _has(db: Database, ident: int, status: str) -> bool:
    return any(host["status"] == status for host in _hosts(db, ident))


def _mark(db: Database, ident: int, host_id: int, status: str, operation: str | None = None, detail: str = "") -> None:
    db.execute("UPDATE rollout_hosts SET status=?, operation_id=COALESCE(?,operation_id), detail=? "
               "WHERE rollout_id=? AND host_id=?", (status, operation, detail[:500], ident, host_id))


def _end(db: Database, ident: int, status: str) -> None:
    with db.connect() as live:
        changed = live.execute("UPDATE rollouts SET status=? WHERE id=? AND status='active'", (status, ident)).rowcount
    if changed:
        db.audit(f"rollout_{status}", detail={"rollout": ident})


def _sync(db: Database, ident: int) -> None:
    """Take over what happened to the canary, and notice interrupted or finished rollouts."""
    for host in _hosts(db, ident):
        if host["status"] == "staged":
            operation = db.one("SELECT status FROM operations WHERE id=?", (host["operation_id"],))
            if operation and operation["status"] == "confirmed":
                _mark(db, ident, host["host_id"], "confirmed")
            elif not operation or operation["status"] in ("reverted_verified", "failed"):
                _mark(db, ident, host["host_id"], "failed", detail="The change was not kept on the first host")
        elif host["status"] == "running" and host["claimed_at"] < time.time() - _CLAIM_SECONDS:
            _mark(db, ident, host["host_id"], "failed", detail="NixFence was interrupted; check this host")
    states = [host["status"] for host in _hosts(db, ident)]
    if "failed" in states:
        _end(db, ident, "stopped")
    elif not set(states) & {"waiting", "running", "staged"}:
        _end(db, ident, "done")
    elif "confirmed" not in states and not set(states) & {"running", "staged"} and _started(db, ident):
        _end(db, ident, "stopped")  # the canary was removed from NixFence before it was confirmed


def _started(db: Database, ident: int) -> bool:
    return bool(db.one("SELECT 1 FROM rollouts WHERE id=? AND canary_staged=1", (ident,)))


def _run_next(db: Database, connect: Connect, ident: int, *, canary: bool) -> None:
    with db.connect() as live:
        live.execute("BEGIN IMMEDIATE")
        busy = live.execute("SELECT 1 FROM rollout_hosts WHERE rollout_id=? AND status='running'", (ident,)).fetchone()
        row = live.execute("SELECT host_id FROM rollout_hosts WHERE rollout_id=? AND status='waiting' "
                           "ORDER BY position LIMIT 1", (ident,)).fetchone()
        if busy or not row:
            raise ChangeError("A host is being changed right now")
        host_id = row["host_id"]
        live.execute("UPDATE rollout_hosts SET status='running', claimed_at=? WHERE rollout_id=? AND host_id=?",
                     (int(time.time()), ident, host_id))
    plan = db.one("SELECT * FROM rollouts WHERE id=?", (ident,))
    operation = None
    try:
        host, ssh = connect(host_id)
        operation = stage_change(db, host, ssh, kind=plan["kind"], target=json.loads(plan["target"]),
                                 desired=plan["desired"] == "on", seconds=plan["seconds"])["id"]
        if canary:
            db.execute("UPDATE rollouts SET canary_staged=1 WHERE id=?", (ident,))
            _mark(db, ident, host_id, "staged", operation)
            return
        confirm_change(db, host, ssh, operation)
        _mark(db, ident, host_id, "confirmed", operation)
    except ChangeError as exc:
        already = operation is None and str(exc) == ALREADY_SET
        _mark(db, ident, host_id, "unchanged" if already else "failed", operation, "" if already else str(exc))
    except (RemoteError, OSError, ValueError) as exc:
        _mark(db, ident, host_id, "failed", operation, str(exc))
