"""Find changes made to a host outside NixFence.

The newest snapshot of a host is its expected state. Confirming a change updates the
expected state with that change alone, so anything else that differs on the host was
done by someone or something else.
"""
from __future__ import annotations

import hashlib
import json
from ipaddress import ip_network

from .database import Database
from .remote import ChangeError, call
from .ssh import SSH, Host


def read_state(ssh: SSH) -> dict[str, list[str]]:
    try:
        return call(ssh, "snapshot")["items"]
    except ChangeError as exc:
        # Helpers from before 0.4 speak the same protocol but do not know this command.
        raise ChangeError("The NixFence host helper is too old for this; run host/install.sh again "
                          f"on the host ({exc})") from exc


def compare(old: dict[str, list[str]], new: dict[str, list[str]]) -> list[dict]:
    changes = []
    for item in sorted(old.keys() | new.keys()):
        before, after = old.get(item, []), new.get(item, [])
        added, removed = sorted(set(after) - set(before)), sorted(set(before) - set(after))
        if added or removed:
            changes.append({"item": item, "added": added, "removed": removed})
    return changes


def compare_snapshots(db: Database, host_id: int, old: int, new: int) -> list[dict]:
    states = []
    for ident in (old, new):
        row = db.one("SELECT state FROM snapshots WHERE id=? AND host_id=?", (ident, host_id))
        if not row:
            raise ChangeError("Saved state not found")
        states.append(json.loads(row["state"]))
    return compare(*states)


def digest(state: dict) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode("utf-8")).hexdigest()


def check(db: Database, host: Host, ssh: SSH) -> dict:
    """Compare the host with its expected state. Changes nothing."""
    _require_settled(db, host)
    state = read_state(ssh)
    expected = db.latest_snapshot(host.id)
    return {"expected": expected and {key: expected[key] for key in ("id", "created_at", "reason")},
            "changes": compare(json.loads(expected["state"]), state) if expected else [],
            "digest": digest(state)}


def accept(db: Database, host: Host, ssh: SSH, reviewed: str) -> dict:
    """Make the state the administrator reviewed the expected one."""
    _require_settled(db, host)
    state = read_state(ssh)
    if digest(state) != reviewed:
        raise ChangeError("The host changed again after you checked it; review the differences first")
    ident = db.add_snapshot(host.id, "accepted", state)
    db.audit("state_accepted", host_id=host.id, detail={"snapshot": ident})
    return {"id": ident}


def expect_change(db: Database, op: dict) -> None:
    """Carry a confirmed change over to the expected state."""
    snapshot = db.latest_snapshot(op["host_id"])
    if not snapshot:
        return
    state = json.loads(snapshot["state"])
    target, enabled = json.loads(op["target"]), op["desired"] == "on"
    for scope in ("runtime", "permanent"):
        if op["kind"] == "selinux_boolean":
            state[f"selinux/{scope}/{target['name']}"] = [op["desired"]]
            continue
        setting, entry = _entry(op["kind"], target)
        key = f"{scope}/{target['zone']}/{setting}"
        entries = set(state.get(key, [])) - {entry}
        state[key] = sorted(entries | {entry} if enabled else entries)
    db.add_snapshot(op["host_id"], f"change {op['id']}", state)


def _entry(kind: str, target: dict) -> tuple[str, str]:
    """The zone setting and the entry in it, as firewall-cmd lists them."""
    if kind == "firewall_service":
        return "services", target["service"]
    port = f"{target['port']}-{target['port_end']}" if target.get("port_end") else str(target["port"])
    if kind == "firewall_port":
        return "ports", f"{port}/{target['protocol']}"
    network = ip_network(target["source"])
    return "rich rules", (f'rule family="ipv{network.version}" source address="{network}" '
                          f'port port="{port}" protocol="{target["protocol"]}" accept')


def _require_settled(db: Database, host: Host) -> None:
    if db.unresolved(host.id):
        raise ChangeError("Confirm or revert the open change on this host first")
