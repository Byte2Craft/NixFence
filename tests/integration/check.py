"""Checks that run inside the NixFence image against the disposable host (see run.sh and vm.sh)."""
import json
import os
import sys
import time
from pathlib import Path

from nixfence import drift, monitor, rollout
from nixfence.config import Settings
from nixfence.database import Database
from nixfence.models import FirewallPolicy
from nixfence.plan import preview
from nixfence.remote import (HELPER, ChangeError, RemoteError, call, confirm_change, inspect,
                             revert_change, stage_change, verify_change)
from nixfence.ssh import SSH, Host

DATA = Path("/data")
settings = Settings(database=DATA / "it.sqlite3", admin_user="admin", admin_password_file=DATA / "unused",
                    ssh_key=DATA / "id_ed25519", known_hosts=DATA / "known_hosts", web_dir=Path("/app/web"),
                    cookie_secure=False, allowed_origin="http://127.0.0.1:8080")
ADDRESS, PORT = os.getenv("IT_HOST", "managed-host"), int(os.getenv("IT_PORT", "22"))
db = Database(settings.database)
if not db.one("SELECT id FROM hosts"):
    db.execute("INSERT INTO hosts (name,address,ssh_port,ssh_user,created_at) VALUES ('it',?,?,'nixfence',0)",
               (ADDRESS, PORT))
host = Host(1, "it", ADDRESS, PORT, "nixfence")
ssh = SSH(settings, host)


def ports():
    reply = call(ssh, "zone", "public")["ports"]
    return reply["runtime"], reply["permanent"]


def expect(ok, message):
    print(("ok    " if ok else "FAIL  ") + message, flush=True)
    if not ok:
        sys.exit(1)


def refused(action, *errors):
    try:
        action()
    except errors:
        return True
    return False


def stage(port, allow, seconds):
    return stage_change(db, host, ssh, kind="firewall_port", desired=allow, seconds=seconds,
                        target={"zone": "public", "port": port, "protocol": "tcp"})["id"]


def changes():
    info = inspect(host, ssh)
    expect(info["firewalld"] == "running", f"inspected {info['os']['name']}, SELinux {info['selinux']}")
    for command in (["/bin/sh", "-c", "id"], ["tee", "/etc/x"], ["systemd-run", "id"], ["firewall-cmd", "--state"],
                    ["python3", HELPER, "inspect"]):
        expect(refused(lambda: ssh.sudo(*command), RemoteError), f"sudo refuses {command[0]}")
    expect(refused(lambda: ssh.run("cat", "/var/lib/nixfence/lock"), RemoteError), "SSH user cannot read helper state")
    expect(refused(lambda: ssh.run("sh", "-c", f"echo >> {HELPER}"), RemoteError), "SSH user cannot modify the helper")
    expect(refused(lambda: stage(22, False, 60), ChangeError), "removing the SSH port is refused")

    op = stage(8443, True, 60)
    expect(ports() == (["8443/tcp"], []), "staged port is runtime-only")
    expect(refused(lambda: call(ssh, "stage-port", "f" * 32, "60", "public", "81", "tcp", "on"), ChangeError),
           "host refuses a second change while one is pending")
    expect(confirm_change(db, host, ssh, op)["status"] == "confirmed", "change confirmed")
    expect(ports() == (["8443/tcp"], ["8443/tcp"]), "confirmed port is permanent")

    op = stage(8443, False, 60)
    expect(ports() == ([], ["8443/tcp"]), "staged removal is runtime-only")
    expect(revert_change(db, host, ssh, op)["status"] == "reverted_verified", "removal reverted")
    expect(ports() == (["8443/tcp"], ["8443/tcp"]), "revert restored the port")

    op = stage(9090, True, 10)
    time.sleep(16)
    expect("9090/tcp" not in ports()[0], "host timer rolled the port back")
    expect(verify_change(db, host, ssh, op)["status"] == "reverted_verified", "rollback verified from host record")


def rules():
    """Services and source-restricted ports share the port code path; check firewalld accepts them."""
    source = {"zone": "public", "port": 5432, "protocol": "tcp", "source": "10.0.0.0/8"}
    source6 = {**source, "source": "fd00::/8"}
    service = {"zone": "public", "service": "https"}
    for kind, target, entry in (("firewall_service", service, "https"),
                                ("firewall_source_port", source, 'address="10.0.0.0/8"'),
                                ("firewall_source_port", source6, 'address="fd00::/8"')):
        def listed():
            reply = call(ssh, "zone", "public")
            lists = reply["services"] if kind == "firewall_service" else reply["rich_rules"]
            return [any(entry in item for item in lists[key]) for key in ("runtime", "permanent")]

        def change(desired, seconds=60):
            return stage_change(db, host, ssh, kind=kind, target=target, desired=desired, seconds=seconds)["id"]

        op = change(True, 10)
        expect(listed() == [True, False], f"{entry}: staged rule is runtime-only")
        time.sleep(16)
        expect(listed() == [False, False], f"{entry}: host timer rolled it back")
        verify_change(db, host, ssh, op)
        confirm_change(db, host, ssh, change(True))
        expect(listed() == [True, True], f"{entry}: confirmed rule is permanent")
        confirm_change(db, host, ssh, change(False))
        expect(listed() == [False, False], f"{entry}: rule removed")
    expect(refused(lambda: stage_change(db, host, ssh, kind="firewall_service", desired=False, seconds=60,
                                        target={"zone": "public", "service": "ssh"}), ChangeError),
           "removing the ssh service is refused")


def ranges():
    """firewalld splits and swallows ranges; a rollback must give back exactly what was open."""
    def span(first, last, allow, seconds=60):
        return stage_change(db, host, ssh, kind="firewall_port", desired=allow, seconds=seconds,
                            target={"zone": "public", "port": first, "port_end": last, "protocol": "tcp"})["id"]

    start = ports()
    confirm_change(db, host, ssh, span(7000, 7010, True))
    before = ports()
    expect("7000-7010/tcp" in before[1], "range opened")
    op = span(7011, 7020, True, 10)
    time.sleep(16)
    verify_change(db, host, ssh, op)
    expect(ports() == before, "rollback of a neighbouring range left the first range intact")
    expect(refused(lambda: span(7005, 7030, True), ChangeError), "overlapping range is refused")
    expect(refused(lambda: span(7003, 7005, False), ChangeError), "removing a part of a range is refused")
    expect(ports() == before, "refusals changed nothing")
    revert_change(db, host, ssh, span(7000, 7010, False))
    expect(ports() == before, "reverting a removal restored the range")
    confirm_change(db, host, ssh, span(7000, 7010, False))
    expect(ports() == start, "range removed")


BOOLEAN = "httpd_can_network_connect"


def stage_boolean(enabled, seconds):
    return stage_change(db, host, ssh, kind="selinux_boolean", desired=enabled, seconds=seconds,
                        target={"name": BOOLEAN})["id"]


def state(op_id):
    """[runtime, stored] as the host reports it now."""
    return call(ssh, "status", op_id)["current"]


def selinux():
    expect(inspect(host, ssh)["selinux"] == "Enforcing", "SELinux is enforcing")
    op = stage_boolean(True, 60)
    expect(state(op) == [True, False], "staged boolean is runtime-only")
    expect(revert_change(db, host, ssh, op)["status"] == "reverted_verified", "boolean reverted")
    expect(state(op) == [False, False], "revert restored the boolean")
    op = stage_boolean(True, 10)
    time.sleep(20)
    expect(state(op) == [False, False], "host timer rolled the boolean back")
    expect(verify_change(db, host, ssh, op)["status"] == "reverted_verified", "boolean rollback verified")
    op = stage_boolean(True, 120)
    expect(confirm_change(db, host, ssh, op)["status"] == "confirmed", "boolean confirmed")
    expect(state(op) == [True, True], "confirmed boolean is stored")


def recovered():
    """After a reboot: the pending change is undone, earlier confirmed changes are kept."""
    op_id = db.one("SELECT id FROM operations WHERE status='pending'")["id"]
    for _ in range(30):
        if call(ssh, "status", op_id)["state"] != "pending":
            break
        time.sleep(2)
    expect(verify_change(db, host, ssh, op_id)["status"] == "reverted_verified", "boot recovery undid the change")
    expect(ports() == (["8443/tcp"], ["8443/tcp"]), "only the confirmed port is open")
    boolean = db.one("SELECT id FROM operations WHERE kind='selinux_boolean' AND status='confirmed'")["id"]
    expect(state(boolean) == [True, True], "confirmed boolean survived the reboot")


def group_change():
    """Two entries for the same machine: the second one is reached and already has the change."""
    db.execute("INSERT OR IGNORE INTO hosts (name,address,ssh_port,ssh_user,created_at) VALUES ('it2',?,?,'nixfence',0)",
               (ADDRESS, PORT))
    second = Host(db.one("SELECT id FROM hosts WHERE name='it2'")["id"], "it2", ADDRESS, PORT, "nixfence")
    machines = {host.id: (host, ssh), second.id: (second, SSH(settings, second))}
    group = {"id": db.save_group(None, "pair", list(machines)), "name": "pair"}
    plan = {"kind": "firewall_port", "target": {"zone": "public", "port": 7443, "protocol": "tcp"}, "seconds": 60}
    for desired in (True, False):
        state = rollout.start(db, machines.get, group=group, canary=host.id, desired=desired, **plan)
        expect(state["phase"] == "canary", "rollout waits for the first host")
        confirm_change(db, host, ssh, state["hosts"][0]["operation_id"])
        state = rollout.advance(db, machines.get, state["id"])
        expect([item["status"] for item in state["hosts"]] == ["confirmed", "unchanged"] and state["phase"] == "done",
               "rollout finished")


def policy():
    """Follow the previewed steps until the zone matches, then put the zone back."""
    def rule(name, priority, source, port):
        return {"id": name, "priority": priority, "source": source, "protocol": "tcp", "destination_port": port,
                "action": "ACCEPT"}

    def follow(rules):
        done = []
        while True:
            out = preview(FirewallPolicy.model_validate({"name": "it", "rules": rules}), drift.read_state(ssh),
                          "public", 22)
            expect(not out["blockers"] and len(done) < 12, f"{len(out['steps'])} steps left")
            if not out["steps"]:
                return done, out
            step = dict(out["steps"][0])
            allow = step.pop("allow")
            kind = ("firewall_service" if "service" in step else
                    "firewall_source_port" if "source" in step else "firewall_port")
            confirm_change(db, host, ssh, stage_change(db, host, ssh, kind=kind, target=step, desired=allow,
                                                       seconds=60)["id"])
            done.append((allow, step.get("service") or step["port"]))

    zone = call(ssh, "zone", "public")
    services = set(zone["services"]["permanent"]) - {"ssh"}
    confirm_change(db, host, ssh, stage_change(db, host, ssh, kind="firewall_port", desired=True, seconds=60, target={
        "zone": "public", "port": 8000, "port_end": 8010, "protocol": "tcp"})["id"])
    done, out = follow([rule("db4", 1, "10.0.0.0/8", 5432), rule("db6", 2, "fd00::/8", 5432),
                        rule("app4", 3, "0.0.0.0/0", 8005), rule("app6", 4, "::/0", 8005)])
    expect(done[:2] == [(True, 5432)] * 2 and done[done.index((False, 8000)) + 1] == (True, 8005),
           f"access is opened first, and 8005 right after the range around it is closed: {done}")
    zone = call(ssh, "zone", "public")
    # 8443 was opened by an earlier check; the policy does not name it, so it is closed as well.
    expect(zone["ports"]["runtime"] == zone["ports"]["permanent"] == ["8005/tcp"], "only the port of the policy is open")
    expect(zone["services"]["permanent"] == ["ssh"], "only SSH is left of the services")
    expect(any("ssh" in item for item in out["kept"]), "the preview says that SSH stays")
    follow([])
    for service in sorted(services):
        confirm_change(db, host, ssh, stage_change(db, host, ssh, kind="firewall_service", desired=True, seconds=60,
                                                   target={"zone": "public", "service": service})["id"])
    confirm_change(db, host, ssh, stage(8443, True, 60))


def differences():
    found = drift.check(db, host, ssh)["changes"]
    return {f"{change['item']} {sign}{entry}" for change in found
            for sign, key in (("+", "added"), ("-", "removed")) for entry in change[key]}


def scheduled_check(expected):
    monitor.run(db, lambda each: SSH(settings, each), lambda seconds: None)
    row = db.one("SELECT status,detail FROM host_checks WHERE host_id=1")
    expect(row["status"] == ("changed" if expected else "ok") and set(json.loads(row["detail"])) == expected,
           f"the scheduled check found the same: {row['status']}")


command = sys.argv[1]
if command == "changes":
    changes()
elif command == "rules":
    rules()
elif command == "ranges":
    ranges()
elif command == "save-state":
    drift.accept(db, host, ssh, drift.check(db, host, ssh)["digest"])
    expect(not differences(), "saved the state of the host")
elif command == "drift":  # the outside changes that must be found, nothing else
    found = differences()
    expect(found == set(sys.argv[2:]), f"changes made outside NixFence: {sorted(found) or 'none'}")
    scheduled_check(set(sys.argv[2:]))
elif command == "group":
    group_change()
elif command == "policy":
    policy()
elif command == "selinux":
    selinux()
elif command == "recovered":
    recovered()
elif command == "stage-boolean":
    stage_boolean(sys.argv[2] == "on", int(sys.argv[3]))
elif command == "stage":
    stage(int(sys.argv[2]), True, int(sys.argv[3]))
    expect(f"{sys.argv[2]}/tcp" in ports()[0], "change staged")
elif command == "rolled-back":
    op_id = db.one("SELECT id FROM operations WHERE status='pending'")["id"]
    expect(verify_change(db, host, ssh, op_id)["status"] == "reverted_verified", "rollback completed after retry")
    expect(f"{sys.argv[2]}/tcp" not in ports()[0], "port is closed")
