import time

import pytest

from nixfence.remote import expire_operations
from nixfence.ssh import Result


def test_expired_operation_is_not_declared_rolled_back(enrolled):
    client, db, _fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 9090, "protocol": "tcp", "allow": True})
    assert out.status_code == 200, out.text
    op_id = out.json()["id"]
    db.execute("UPDATE operations SET expires_at=? WHERE id=?", (int(time.time()) - 2, op_id))
    expire_operations(db)
    status = db.one("SELECT status FROM operations WHERE id=?", (op_id,))["status"]
    assert status == "needs_review"
    assert client.post(f"/api/v1/operations/{op_id}/confirm", headers=headers).status_code == 409


def test_selinux_revert_real_command_path(enrolled):
    client, _db, fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/selinux", headers=headers,
                      json={"name": "httpd_can_network_connect", "enabled": True})
    assert out.status_code == 200, out.text
    op_id = out.json()["id"]
    assert fake.booleans["httpd_can_network_connect"]
    out = client.post(f"/api/v1/operations/{op_id}/revert", headers=headers)
    assert out.status_code == 200, out.text
    assert fake.booleans["httpd_can_network_connect"] is False


@pytest.mark.parametrize("bad_zone", ["public; rm -rf /", "-evil", "a b", "../"]) 
def test_firewall_target_zone_is_validated(enrolled, bad_zone):
    client, _db, fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": bad_zone, "port": 8443, "protocol": "tcp", "allow": True})
    assert out.status_code == 409
    assert not fake.timers


def test_selinux_boolean_name_rejects_command_metacharacters(enrolled):
    client, _db, fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/selinux", headers=headers,
                      json={"name": "foo; touch /tmp/wrong", "enabled": True})
    assert out.status_code == 409
    assert not fake.timers


def test_firewall_observes_existing_port_state(enrolled):
    client, _db, fake, headers, host_id = enrolled
    fake.ports = {False: {"8443/tcp"}, True: {"8443/tcp"}}
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 8443, "protocol": "tcp", "allow": True})
    assert out.status_code == 409
    assert not fake.timers


def stage(client, headers, host_id, port=9090, allow=True):
    return client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                       json={"zone": "public", "port": port, "protocol": "tcp", "allow": allow})


def act(client, headers, op_id, action):
    return client.post(f"/api/v1/operations/{op_id}/{action}", headers=headers)


def test_rollback_restores_runtime_and_permanent_independently(enrolled):
    client, _db, fake, headers, host_id = enrolled
    fake.ports = {False: {"8080/tcp"}, True: set()}
    op_id = stage(client, headers, host_id, 8080, allow=False).json()["id"]
    assert fake.ports == {False: set(), True: set()}
    fake.ports[True].add("8080/tcp")  # as if confirmation stopped halfway
    assert fake.fire_timer(op_id) == 0
    assert fake.ports == {False: {"8080/tcp"}, True: set()}
    assert not any("--reload" in c for c in fake.calls)


def test_timer_rollback_is_verified_and_unlocks_host(enrolled):
    client, db, fake, headers, host_id = enrolled
    op_id = stage(client, headers, host_id).json()["id"]
    assert fake.fire_timer(op_id) == 0
    db.execute("UPDATE operations SET expires_at=1")
    expire_operations(db)
    assert stage(client, headers, host_id, 9091).status_code == 409
    assert act(client, headers, op_id, "verify").json()["status"] == "reverted_verified"
    assert stage(client, headers, host_id, 9091).status_code == 200


def test_failed_rollback_stays_pending_so_systemd_retries(enrolled):
    client, _db, fake, headers, host_id = enrolled
    op_id = stage(client, headers, host_id).json()["id"]
    fake.fail = lambda args: args[0] == "firewall-cmd"
    assert fake.fire_timer(op_id) == 1
    fake.fail = lambda args: False
    assert fake.fire_timer(op_id) == 0
    assert fake.ports[False] == set()


def test_lost_replies_are_resolved_from_the_host_record(enrolled):
    client, _db, fake, headers, host_id = enrolled
    fake.drop_reply = True
    assert stage(client, headers, host_id).status_code == 502
    fake.drop_reply = False
    op_id = client.get("/api/v1/operations").json()["items"][0]["id"]
    assert act(client, headers, op_id, "verify").json()["status"] == "pending"
    fake.drop_reply = True
    assert act(client, headers, op_id, "confirm").status_code == 502
    fake.drop_reply = False
    # The host had already confirmed, so a revert must report that instead of claiming a rollback.
    assert act(client, headers, op_id, "revert").json()["status"] == "confirmed"
    assert fake.ports[True] == {"9090/tcp"}


def test_confirm_refused_without_timer_or_after_outside_change(enrolled):
    client, _db, fake, headers, host_id = enrolled
    op_id = stage(client, headers, host_id).json()["id"]
    fake.ports[False].clear()
    assert act(client, headers, op_id, "confirm").status_code == 409
    fake.ports[False].add("9090/tcp")
    fake.timers.clear()
    assert act(client, headers, op_id, "verify").status_code == 502
    assert act(client, headers, op_id, "confirm").status_code == 409
    assert fake.ports[True] == set()
    assert act(client, headers, op_id, "revert").json()["status"] == "reverted_verified"


def test_operation_from_earlier_beta_is_checked_against_original_state(enrolled):
    client, db, fake, headers, host_id = enrolled
    old = "a" * 32
    db.execute("INSERT INTO operations (id,host_id,kind,target,desired,before_runtime,before_permanent,status,"
               "expires_at,created_at) VALUES (?,?,'firewall_port',?,'on',0,0,'needs_review',1,1)",
               (old, host_id, '{"port": 8443, "protocol": "tcp", "zone": "public"}'))
    fake.ports[False].add("8443/tcp")
    assert act(client, headers, old, "verify").status_code == 502
    fake.ports[False].clear()
    assert act(client, headers, old, "verify").json()["status"] == "reverted_verified"


@pytest.mark.parametrize("argv", [
    [], ["sh", "-c", "id"], ["inspect", "extra"], ["confirm", "../../etc/passwd"], ["rollback", "A" * 32],
    ["stage-port", "a" * 32, "9999", "public", "80", "tcp", "on"],
    ["stage-port", "a" * 32, "300", "--reload", "80", "tcp", "on"],
    ["stage-port", "a" * 32, "300", "public", "080", "tcp", "on"],
    ["stage-port", "a" * 32, "300", "public", "65536", "tcp", "on"],
    ["stage-port", "a" * 32, "300", "public", "80", "sctp", "on"],
    ["stage-port", "a" * 32, "300", "public", "80", "tcp", "maybe"],
    ["stage-port", "a" * 32 + "\n", "300", "public", "80", "tcp", "on"],
    ["stage-boolean", "a" * 32, "300", "-P", "on"],
])
def test_helper_refuses_anything_outside_its_operations(enrolled, argv):
    fake = enrolled[2]
    fake.calls.clear()
    assert fake.helper.main(argv) == 2
    assert not any("add-port" in part or c[0] in ("setsebool", "systemd-run") for c in fake.calls for part in c)


def test_missing_helper_is_reported(enrolled):
    client, _db, fake, headers, host_id = enrolled
    fake.sudo = lambda *a, **k: Result(1, "", "sudo: a password is required")
    out = client.get(f"/api/v1/hosts/{host_id}/inspect")
    assert out.status_code == 502 and "host/install.sh" in out.json()["detail"]


def test_reboot_recovers_only_unconfirmed_changes(enrolled):
    client, _db, fake, headers, host_id = enrolled
    done = stage(client, headers, host_id, 8443).json()["id"]
    assert act(client, headers, done, "confirm").status_code == 200
    op_id = stage(client, headers, host_id).json()["id"]
    assert fake.helper.cmd_recover()["restored"] == []  # its timer is still running
    fake.ports[True].add("9090/tcp")  # power lost between the permanent rule and the decision
    fake.timers.clear()
    assert fake.helper.cmd_recover()["restored"] == [op_id]
    assert fake.ports == {False: {"8443/tcp"}, True: {"8443/tcp"}}
    assert act(client, headers, op_id, "verify").json()["status"] == "reverted_verified"


def test_selinux_rollback_restores_differing_runtime_and_stored_values(enrolled):
    client, _db, fake, headers, host_id = enrolled
    name = "httpd_can_network_connect"
    fake.booleans[name], fake.stored[name] = True, False
    out = client.post(f"/api/v1/hosts/{host_id}/changes/selinux", headers=headers,
                      json={"name": name, "enabled": False})
    fake.stored[name] = True  # as if confirmation stopped halfway
    assert fake.fire_timer(out.json()["id"]) == 0
    assert (fake.booleans[name], fake.stored[name]) == (True, False)
