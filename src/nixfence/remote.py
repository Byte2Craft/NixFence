"""Host inspection and watchdog-protected changes through the constrained host helper.

The control plane never sends shell code. It names one of the operations implemented
by host/nixfence-helper, which validates the arguments again, schedules its own
rollback timer and keeps the authoritative record of every operation on the host.
"""
from __future__ import annotations

import json
import time
from uuid import uuid4

from .database import UNRESOLVED, Database
from .ssh import Host, RemoteError, SSH

HELPER = "/usr/local/libexec/nixfence-helper"
PROTOCOL = 3
_SUPPORTED = {"rocky", "almalinux", "rhel"}
_SUPPORTED_RELEASES = {"9", "10"}
ALREADY_SET = "Host already has the requested state"  # as host/nixfence-helper words it
_UNKNOWN_BEFORE = -1  # the host has not yet reported the state it recorded before the change
_STAGING_GRACE = 240  # seconds a stage request may still be running


class ChangeError(ValueError):
    """The request was refused; it did not change the host."""


def call(ssh: SSH, *args: str) -> dict:
    """Run one helper operation. Saving an SELinux boolean rebuilds the policy, hence the timeout.

    Raises ChangeError when refused, RemoteError when it failed."""
    res = ssh.sudo(HELPER, *args, expect=(0, 1, 2), timeout=180)
    try:
        reply = json.loads(res.stdout)
        ok = reply["ok"]
    except (ValueError, KeyError, TypeError):
        raise RemoteError("NixFence host helper is missing or not permitted by sudo; run host/install.sh "
                          f"on the host. {res.stderr[-200:]}".strip()) from None
    if reply.get("protocol") != PROTOCOL:
        raise RemoteError("NixFence host helper version does not match; run host/install.sh again on the host")
    if ok:
        return reply
    if res.code == 2:
        raise ChangeError(reply["error"])
    raise RemoteError(reply["error"])


def inspect(host: Host, ssh: SSH) -> dict:
    info = call(ssh, "inspect")
    if info["os"]["id"] not in _SUPPORTED or info["os"]["version"].split(".")[0] not in _SUPPORTED_RELEASES:
        raise ChangeError("Only Rocky Linux, AlmaLinux and RHEL hosts of release 9 or 10 are supported")
    if info["firewalld"] != "running":
        raise ChangeError("firewalld is not running")
    return {"host": host.name, **{k: v for k, v in info.items() if k not in ("ok", "protocol")}}


def _set(db: Database, op_id: str, status: str, detail: str = "") -> None:
    db.execute("UPDATE operations SET status=?, detail=? WHERE id=?", (status, detail[:500], op_id))


def _load(db: Database, host: Host, op_id: str, allowed: tuple[str, ...], message: str) -> dict:
    op = db.one("SELECT * FROM operations WHERE id=?", (op_id,))
    if not op:
        raise ChangeError("Operation not found")
    if op["host_id"] != host.id or op["status"] not in allowed:
        raise ChangeError(message)
    if op["status"] == "staging" and op["created_at"] > time.time() - _STAGING_GRACE:
        raise ChangeError("The change is still being staged; try again shortly")
    return op


def _record_host_state(db: Database, op_id: str, reply: dict) -> int:
    """Store what the host reported. The deadline uses the remaining time, not the host's clock."""
    expires_at = int(time.time()) + reply["remaining"]
    runtime, permanent = reply["before"]
    db.execute("UPDATE operations SET before_runtime=?, before_permanent=?, expires_at=? WHERE id=?",
               (int(runtime), None if permanent is None else int(permanent), expires_at, op_id))
    return expires_at


def _port_text(target: dict) -> str:
    return f"{target['port']}-{target['port_end']}" if target.get("port_end") else str(target["port"])


def stage_change(db: Database, host: Host, ssh: SSH, *, kind: str, target: dict,
                 desired: bool, seconds: int) -> dict:
    op_id = uuid4().hex
    state = "on" if desired else "off"
    if kind in ("firewall_port", "firewall_source_port"):
        # The helper protects the ports sshd listens on; this also covers a forwarded SSH port.
        last = target.get("port_end") or target["port"]
        if not desired and target["port"] <= host.ssh_port <= last and target["protocol"] == "tcp":
            raise ChangeError("Removing the SSH management port is blocked")
        command = ("stage-port", op_id, str(seconds), target["zone"], _port_text(target),
                   target["protocol"], state)
        if kind == "firewall_source_port":
            command = ("stage-source-port", *command[1:-1], target["source"], state)
    elif kind == "firewall_service":
        command = ("stage-service", op_id, str(seconds), target["zone"], target["service"], state)
    elif kind == "selinux_boolean":
        command = ("stage-boolean", op_id, str(seconds), target["name"], state)
    else:
        raise ChangeError("Unsupported operation")
    try:
        db.lock_host(host.id, {"id": op_id, "kind": kind, "target": json.dumps(target, sort_keys=True),
                               "desired": state, "before_runtime": _UNKNOWN_BEFORE,
                               "expires_at": int(time.time()) + seconds})
    except ValueError as exc:
        raise ChangeError(str(exc)) from exc
    try:
        reply = call(ssh, *command)
    except ChangeError as exc:
        _set(db, op_id, "failed", str(exc))
        raise
    except (RemoteError, OSError) as exc:
        # The request may have reached the host. Its own timer still protects it.
        _set(db, op_id, "needs_review", str(exc))
        db.audit("change_failed", host_id=host.id, detail={"id": op_id})
        raise RemoteError(f"Operation {op_id} needs review: {exc}") from exc
    expires_at = _record_host_state(db, op_id, reply)
    _set(db, op_id, "pending")
    db.audit("change_staged", host_id=host.id,
             detail={"id": op_id, "kind": kind, "target": target, "desired": state, "expires_at": expires_at})
    return {"id": op_id, "host_id": host.id, "kind": kind, "target": target,
            "desired": desired, "status": "pending", "expires_at": expires_at,
            "rollback_seconds": seconds,
            "confirmation_note": "Confirm makes the change permanent"}


def _finish(db: Database, host: Host, op: dict, status: str, detail: str = "") -> dict:
    _set(db, op["id"], status, detail)
    action = {"confirmed": "change_confirmed", "reverted_verified": "change_reverted", "failed": "change_not_applied"}[status]
    db.audit(action, host_id=host.id, detail={"id": op["id"], "status": status})
    if status == "confirmed":
        from .drift import expect_change  # drift builds on this module
        expect_change(db, op)
    return {"id": op["id"], "status": status, "persistent": status == "confirmed"}


def confirm_change(db: Database, host: Host, ssh: SSH, op_id: str) -> dict:
    op = _load(db, host, op_id, ("pending",), "Operation is not pending for this host")
    if op["expires_at"] <= time.time():
        raise ChangeError("The rollback deadline has passed; check the host")
    _set(db, op_id, "confirming")
    try:
        call(ssh, "confirm", op_id)
    except ChangeError as exc:
        _set(db, op_id, "needs_review", str(exc))
        raise
    except (RemoteError, OSError) as exc:
        _set(db, op_id, "needs_review", str(exc))
        db.audit("confirm_needs_review", host_id=host.id, detail={"id": op_id})
        raise RemoteError(f"Confirmation incomplete; rollback may still run. Check the host. {exc}") from exc
    return _finish(db, host, op, "confirmed")


def revert_change(db: Database, host: Host, ssh: SSH, op_id: str) -> dict:
    op = _load(db, host, op_id, UNRESOLVED, "Operation cannot be reverted in its present state")
    _set(db, op_id, "reverting")
    try:
        call(ssh, "revert", op_id)
    except ChangeError:
        # Already confirmed, or unknown on this host: report what the host says instead.
        return _resolve(db, host, ssh, op)
    except (RemoteError, OSError) as exc:
        _set(db, op_id, "needs_review", str(exc))
        db.audit("revert_needs_review", host_id=host.id, detail={"id": op_id})
        raise
    return _finish(db, host, op, "reverted_verified")


def verify_change(db: Database, host: Host, ssh: SSH, op_id: str) -> dict:
    """Ask the host what happened to an operation, without changing the host."""
    op = _load(db, host, op_id, UNRESOLVED, "Operation is already resolved")
    return _resolve(db, host, ssh, op)


def _resolve(db: Database, host: Host, ssh: SSH, op: dict) -> dict:
    try:
        reply = call(ssh, "status", op["id"])
        state = reply["state"]
        if state == "confirmed":
            return _finish(db, host, op, "confirmed")
        if state == "reverted":
            return _finish(db, host, op, "reverted_verified")
        if state == "unknown":
            if op["before_runtime"] == _UNKNOWN_BEFORE:
                return _finish(db, host, op, "failed", "The change never reached the host")
            if _matches_original(ssh, op):
                return _finish(db, host, op, "reverted_verified")
            raise RemoteError("The host has no record of this operation and its state differs from the original")
        _record_host_state(db, op["id"], reply)
        if not reply["timer_active"] or not reply["remaining"]:
            raise RemoteError("The change is still active and its rollback has not completed; revert it")
    except (ChangeError, RemoteError, OSError) as exc:
        _set(db, op["id"], "needs_review", str(exc))
        raise
    _set(db, op["id"], "pending")
    return {"id": op["id"], "status": "pending", "persistent": False}


def _matches_original(ssh: SSH, op: dict) -> bool:
    """For operations staged by a beta that did not use the host helper yet."""
    target = json.loads(op["target"])
    if op["kind"] == "selinux_boolean":
        return call(ssh, "booleans")["items"].get(target["name"]) == bool(op["before_runtime"])
    if op["kind"] != "firewall_port":
        return False
    ports = call(ssh, "zone", target["zone"])["ports"]
    spec = f"{target['port']}/{target['protocol']}"
    return ((spec in ports["runtime"]) == bool(op["before_runtime"])
            and (spec in ports["permanent"]) == bool(op["before_permanent"]))


def expire_operations(db: Database) -> None:
    # Never label a timed-out operation "rolled back" without confirming host state.
    db.execute("UPDATE operations SET status='needs_review', detail='Rollback deadline passed: host not yet verified' "
               "WHERE status='pending' AND expires_at<=?", (int(time.time()),))
