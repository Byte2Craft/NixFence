import pytest


def test_requires_authentication(environment):
    client, *_ = environment
    assert client.get("/healthz").status_code == 200
    assert client.get("/api/v1/hosts").status_code == 401
    assert client.get("/api/v1/operations").status_code == 401
    assert client.post("/api/v1/hosts", json={}).status_code == 401


def test_login_logout_and_csrf(authenticated):
    client, _db, _fake, headers = authenticated
    assert client.get("/api/auth/session").status_code == 200
    assert client.post("/api/v1/hosts", json={"name": "server-01"}).status_code == 403
    wrong_origin = {"X-CSRF-Token": headers["X-CSRF-Token"], "Origin": "https://evil.example"}
    assert client.post("/api/auth/logout", headers=wrong_origin).status_code == 403
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/v1/hosts").status_code == 401


def test_bruteforce_guard(environment):
    client, *_ = environment
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 429


def test_real_enrollment_and_inspection(enrolled):
    client, _db, fake, _headers, host_id = enrolled
    rows = client.get("/api/v1/hosts").json()["items"]
    assert len(rows) == 1 and rows[0]["name"] == "rocky-01"
    inspect = client.get(f"/api/v1/hosts/{host_id}/inspect").json()
    assert inspect["firewalld"] == "running"
    assert inspect["os"]["id"] == "rocky"
    assert inspect["selinux"] == "Enforcing"
    assert {request[1] for request in fake.requests} == {"inspect", "snapshot"}


@pytest.mark.parametrize("version,code", [("9.6", 201), ("10.1", 201), ("8.10", 400), ("11.0", 400), ("", 400)])
def test_supported_releases(authenticated, version, code):
    client, _db, fake, headers = authenticated
    fake.os = {**fake.os, "version": version}
    out = client.post("/api/v1/hosts", headers=headers, json={"name": "web", "address": "192.0.2.2",
                                                              "ssh_user": "nixfence"})
    assert out.status_code == code, out.text


def test_reject_unsupported_distro(authenticated):
    client, _db, fake, headers = authenticated
    fake.os = {"id": "ubuntu", "version": "24.04", "name": "Ubuntu"}
    out = client.post("/api/v1/hosts", headers=headers, json={"name": "web", "address": "192.0.2.2",
                                                                 "ssh_user": "nixfence"})
    assert out.status_code == 400
    assert not client.get("/api/v1/hosts").json()["items"]


@pytest.mark.parametrize("address", ["--ProxyCommand=bad", "example.org;echo hello", "host..bad"])
def test_reject_invalid_host_address(authenticated, address):
    client, _db, _fake, headers = authenticated
    out = client.post("/api/v1/hosts", headers=headers, json={"name": "evil", "address": address,
                                                                  "ssh_user": "nixfence"})
    assert out.status_code == 400


def test_firewall_stage_and_confirm(enrolled):
    client, _db, fake, headers, host_id = enrolled
    payload = {"zone": "public", "port": 8443, "protocol": "tcp", "allow": True,
               "rollback_seconds": 300}
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers, json=payload)
    assert out.status_code == 200, out.text
    operation_id = out.json()["id"]
    assert fake.ports == {False: {"8443/tcp"}, True: set()}
    assert fake.timers
    # The watchdog was scheduled before applying any firewall state.
    timer_index = next(i for i, c in enumerate(fake.calls) if c[0] == "systemd-run")
    add_index = next(i for i, c in enumerate(fake.calls) if "--add-port=8443/tcp" in c)
    assert timer_index < add_index
    complete = client.post(f"/api/v1/operations/{operation_id}/confirm", headers=headers)
    assert complete.status_code == 200, complete.text
    assert complete.json()["status"] == "confirmed"
    assert fake.ports[True] == {"8443/tcp"}
    assert not fake.timers
    # A rollback that was already queued must not undo a confirmed change.
    assert fake.fire_timer(operation_id) == 0
    assert fake.ports == {False: {"8443/tcp"}, True: {"8443/tcp"}}
    assert client.get("/api/v1/audit").json()["items"]


def test_firewall_revert(enrolled):
    client, _db, fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 443, "protocol": "tcp", "allow": True})
    assert out.status_code == 200, out.text
    operation_id = out.json()["id"]
    out = client.post(f"/api/v1/operations/{operation_id}/revert", headers=headers)
    assert out.status_code == 200, out.text
    assert out.json()["status"] == "reverted_verified"
    assert fake.ports[False] == set()
    assert not fake.timers


def test_untrusted_no_timer_means_no_live_modification(enrolled):
    client, db, fake, headers, host_id = enrolled
    fake.fail = lambda args: args[0] == "systemd-run"
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 9999, "protocol": "tcp", "allow": True})
    assert out.status_code == 502
    assert not any("--add-port=9999/tcp" in c for c in fake.calls)
    op = db.one("SELECT id, status FROM operations")
    assert op["status"] == "needs_review"
    out = client.post(f"/api/v1/operations/{op['id']}/verify", headers=headers)
    assert out.json()["status"] == "reverted_verified"


def test_block_removal_of_ssh_management_port(enrolled):
    client, _db, fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 22, "protocol": "tcp", "allow": False})
    assert out.status_code == 409
    # 2222 is not the enrolled port, but the host's own sshd listens on it.
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 2222, "protocol": "tcp", "allow": False})
    assert out.status_code == 409
    assert not any(c[0] == "systemd-run" for c in fake.calls)


def test_reject_duplicate_concurrent_host_operation(enrolled):
    client, _db, _fake, headers, host_id = enrolled
    one = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 8443, "protocol": "tcp", "allow": True})
    assert one.status_code == 200
    two = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": 9443, "protocol": "tcp", "allow": True})
    assert two.status_code == 409


def test_selinux_change_is_runtime_only_until_confirmed(enrolled):
    client, _db, fake, headers, host_id = enrolled
    listed = client.get(f"/api/v1/hosts/{host_id}/selinux/booleans").json()
    assert len(listed["items"]) == 2
    out = client.post(f"/api/v1/hosts/{host_id}/changes/selinux", headers=headers,
                      json={"name": "httpd_can_network_connect", "enabled": True})
    assert out.status_code == 200, out.text
    assert fake.booleans["httpd_can_network_connect"] is True
    assert fake.stored["httpd_can_network_connect"] is False
    opid = out.json()["id"]
    out = client.post(f"/api/v1/operations/{opid}/confirm", headers=headers)
    assert out.status_code == 200, out.text
    assert out.json() == {"id": opid, "status": "confirmed", "persistent": True}
    assert not fake.timers
    assert fake.stored["httpd_can_network_connect"] is True


def test_policy_analysis_requires_session_and_csrf(authenticated):
    client, _db, _fake, headers = authenticated
    body = {"name": "smoke", "rules": []}
    assert client.post("/api/v1/policies/analyze", json=body).status_code == 403
    out = client.post("/api/v1/policies/analyze", json=body, headers=headers)
    assert out.status_code == 200 and out.json()["analysis_only"] is True


def test_remove_host_keeps_audit_and_refuses_open_change(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}"
    assert client.delete(path).status_code == 403
    client.post(f"{path}/changes/firewall", headers=headers,
                json={"zone": "public", "port": 8443, "protocol": "tcp", "allow": True})
    assert client.delete(path, headers=headers).status_code == 409
    assert client.delete(f"{path}?force=true", headers=headers).status_code == 200
    assert fake.timers, "the host's own timer must keep running"
    assert client.get("/api/v1/hosts").json()["items"] == []
    assert client.get("/api/v1/operations").json()["items"] == []
    actions = [event["action"] for event in client.get("/api/v1/audit").json()["items"]]
    assert "host_removed" in actions and "host_enrolled" in actions
    assert client.delete(path, headers=headers).status_code == 404


def test_zone_listing(enrolled):
    client, _db, fake, _headers, host_id = enrolled
    fake.ports = {False: {"8443/tcp"}, True: set()}
    out = client.get(f"/api/v1/hosts/{host_id}/firewall?zone=public").json()
    assert out == {"zone": "public", "ports": {"runtime": ["8443/tcp"], "permanent": []},
                   "services": {"runtime": ["ssh"], "permanent": ["ssh"]},
                   "rich_rules": {"runtime": [], "permanent": []}}
    assert client.get(f"/api/v1/hosts/{host_id}/firewall?zone=nope").status_code == 502


def test_service_stage_confirm_and_remove(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/changes/service"
    body = {"zone": "public", "service": "https", "allow": True}
    out = client.post(path, headers=headers, json=body)
    assert out.status_code == 200, out.text
    assert fake.rules["service"] == {False: {"ssh", "https"}, True: {"ssh"}}
    assert client.post(f"/api/v1/operations/{out.json()['id']}/confirm", headers=headers).status_code == 200
    assert "https" in fake.rules["service"][True]
    out = client.post(path, headers=headers, json={**body, "allow": False})
    assert client.post(f"/api/v1/operations/{out.json()['id']}/revert", headers=headers).status_code == 200
    assert "https" in fake.rules["service"][False]


@pytest.mark.parametrize("service,allow", [("ssh", False), ("nope", True), ("--reload", True), ("a b", True)])
def test_service_refusals(enrolled, service, allow):
    client, _db, fake, headers, host_id = enrolled
    out = client.post(f"/api/v1/hosts/{host_id}/changes/service", headers=headers,
                      json={"zone": "public", "service": service, "allow": allow})
    assert out.status_code == 409
    assert not fake.timers and fake.rules["service"][False] == {"ssh"}


def test_port_opened_only_to_a_network(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/changes/firewall"
    body = {"zone": "public", "port": 5432, "source": "10.1.2.3/8", "allow": True}
    out = client.post(path, headers=headers, json=body)
    assert out.status_code == 200, out.text
    assert out.json()["target"]["source"] == "10.0.0.0/8"
    rule = 'rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept'
    assert fake.rules["rich-rule"] == {False: {rule}, True: set()}
    assert fake.ports == {False: set(), True: set()}
    assert fake.fire_timer(out.json()["id"]) == 0
    assert fake.rules["rich-rule"] == {False: set(), True: set()}


def test_source_refusals(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/changes/firewall"
    body = {"zone": "public", "port": 5432, "allow": True}
    assert client.post(path, headers=headers, json={**body, "source": '10.0.0.0/8" accept'}).status_code == 422
    assert client.post(path, headers=headers, json={**body, "source": "0.0.0.0/0"}).status_code == 409
    ssh = {**body, "port": 2222, "source": "10.0.0.0/8", "allow": False}
    assert client.post(path, headers=headers, json=ssh).status_code == 409
    assert not fake.timers


def test_port_range_rolls_back_exactly(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/changes/firewall"
    body = {"zone": "public", "port": 8000, "port_end": 8010, "allow": True}
    fake.ports = {False: {"8005/tcp", "8000-8010/udp"}, True: {"8005/tcp"}}
    out = client.post(path, headers=headers, json=body)
    assert out.status_code == 409 and "8005/tcp" in out.json()["detail"]
    fake.ports[False].discard("8005/tcp")
    assert client.post(path, headers=headers, json=body).status_code == 409  # still in the permanent rules
    fake.ports[True].clear()
    out = client.post(path, headers=headers, json=body)
    assert out.status_code == 200, out.text
    assert fake.ports[False] == {"8000-8010/tcp", "8000-8010/udp"}
    assert fake.fire_timer(out.json()["id"]) == 0
    assert fake.ports == {False: {"8000-8010/udp"}, True: set()}


def test_part_of_a_range_is_not_removed(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/changes/firewall"
    fake.ports = {False: {"8000-8010/tcp"}, True: {"8000-8010/tcp"}}
    out = client.post(path, headers=headers, json={"zone": "public", "port": 8005, "allow": False})
    assert out.status_code == 409 and "8000-8010/tcp as a whole" in out.json()["detail"]
    assert fake.ports[False] == {"8000-8010/tcp"} and not fake.timers
    body = {"zone": "public", "port": 8000, "port_end": 8010, "allow": False}
    assert client.post(path, headers=headers, json=body).status_code == 200


def test_port_range_limits(enrolled):
    client, _db, fake, headers, host_id = enrolled
    path = f"/api/v1/hosts/{host_id}/changes/firewall"
    body = {"zone": "public", "port": 8010, "port_end": 8000, "allow": True}
    assert client.post(path, headers=headers, json=body).status_code == 422
    for first, last in ((20, 30), (2000, 3000)):  # the enrolled SSH port, and the one sshd reports
        out = client.post(path, headers=headers, json={"zone": "public", "port": first, "port_end": last,
                                                       "allow": False})
        assert out.status_code == 409 and "SSH" in out.json()["detail"]
    assert not fake.timers


OLD, NEW = "not-a-default-password-value-123456", "a much better passphrase"


def sign_in(client, password):
    return client.post("/api/auth/login", json={"username": "admin", "password": password}).status_code


def test_change_password(environment, authenticated):
    client, db, _fake, headers = authenticated
    settings = environment[3]
    path = "/api/auth/password"
    db.execute("INSERT INTO sessions VALUES ('other','x',9999999999,NULL)")
    assert client.post(path, json={"current": OLD, "new": NEW}).status_code == 403  # no CSRF token
    assert client.post(path, headers=headers, json={"current": OLD, "new": "short"}).status_code == 422
    assert client.post(path, headers=headers, json={"current": "wrong", "new": NEW}).status_code == 403
    assert client.post(path, headers=headers, json={"current": OLD, "new": NEW}).status_code == 200
    assert client.get("/api/v1/hosts").status_code == 200  # this session stays
    assert not db.one("SELECT 1 FROM sessions WHERE token_hash='other'")
    assert NEW not in str(db.rows("SELECT * FROM settings")) + str(db.rows("SELECT * FROM audit"))
    assert (sign_in(client, OLD), sign_in(client, NEW)) == (401, 200)
    # Writing a new bootstrap password is the recovery path.
    settings.admin_password_file.write_text("recovered-bootstrap-password", encoding="utf-8")
    assert (sign_in(client, NEW), sign_in(client, "recovered-bootstrap-password")) == (401, 200)


def test_password_change_is_throttled(authenticated):
    client, _db, _fake, headers = authenticated
    codes = [client.post("/api/auth/password", headers=headers, json={"current": "wrong", "new": NEW}).status_code
             for _ in range(6)]
    assert codes == [403] * 5 + [429]
