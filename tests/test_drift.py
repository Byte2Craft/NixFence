import pytest

RULE = 'rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept'


def drift(client, host_id):
    out = client.get(f"/api/v1/hosts/{host_id}/drift")
    assert out.status_code == 200, out.text
    return out.json()


def test_no_drift_after_enrolment(enrolled):
    client, db, _fake, _headers, host_id = enrolled
    out = drift(client, host_id)
    assert out["changes"] == [] and out["expected"]["reason"] == "enrolled"
    state = db.latest_snapshot(host_id)["state"]
    assert '"runtime/public/forward-ports": ["port=80:proto=tcp:toport=8080:toaddr="]' in state


@pytest.mark.parametrize("path,body", [
    ("firewall", {"zone": "public", "port": 8000, "port_end": 8010}),
    ("firewall", {"zone": "public", "port": 5432, "source": "10.0.0.0/8"}),
    ("service", {"zone": "public", "service": "https"}),
])
def test_own_changes_are_not_drift(enrolled, path, body):
    client, _db, _fake, headers, host_id = enrolled
    for allow, action in ((True, "revert"), (True, "confirm"), (False, "confirm")):
        out = client.post(f"/api/v1/hosts/{host_id}/changes/{path}", headers=headers, json={**body, "allow": allow})
        assert out.status_code == 200, out.text
        assert client.get(f"/api/v1/hosts/{host_id}/drift").status_code == 409  # change still open
        assert client.post(f"/api/v1/operations/{out.json()['id']}/{action}", headers=headers).status_code == 200
        assert drift(client, host_id)["changes"] == []


def test_outside_changes_stay_visible_until_accepted(enrolled):
    client, db, fake, headers, host_id = enrolled
    fake.rules["rich-rule"][False].add(RULE)
    fake.rules["service"][True].discard("ssh")
    fake.stored["nis_enabled"] = False
    expected = [{"item": "permanent/public/services", "added": [], "removed": ["ssh"]},
                {"item": "runtime/public/rich rules", "added": [RULE], "removed": []},
                {"item": "selinux/permanent/nis_enabled", "added": ["off"], "removed": ["on"]}]
    assert drift(client, host_id)["changes"] == expected

    # Confirming a NixFence change must not hide what others did.
    out = client.post(f"/api/v1/hosts/{host_id}/changes/selinux", headers=headers,
                      json={"name": "httpd_can_network_connect", "enabled": True})
    assert client.post(f"/api/v1/operations/{out.json()['id']}/confirm", headers=headers).status_code == 200
    seen = drift(client, host_id)
    assert seen["changes"] == expected

    accept = f"/api/v1/hosts/{host_id}/drift/accept"
    fake.ports[False].add("31337/tcp")
    out = client.post(accept, headers=headers, json={"digest": seen["digest"]})
    assert out.status_code == 409 and "changed again" in out.json()["detail"]
    seen = drift(client, host_id)
    assert client.post(accept, json={"digest": seen["digest"]}).status_code == 403  # no CSRF token
    assert client.post(accept, headers=headers, json={"digest": seen["digest"]}).status_code == 200
    out = drift(client, host_id)
    assert out["changes"] == [] and out["expected"]["reason"] == "accepted"


def test_host_enrolled_before_snapshots(enrolled):
    client, db, _fake, headers, host_id = enrolled
    db.execute("DELETE FROM snapshots")
    out = drift(client, host_id)
    assert out["expected"] is None and out["changes"] == []
    accept = f"/api/v1/hosts/{host_id}/drift/accept"
    assert client.post(accept, headers=headers, json={"digest": out["digest"]}).status_code == 200
    assert drift(client, host_id)["expected"]["reason"] == "accepted"


def test_old_helper_and_host_removal(enrolled):
    client, db, fake, headers, host_id = enrolled
    del fake.helper.COMMANDS["snapshot"]
    out = client.get(f"/api/v1/hosts/{host_id}/drift")
    assert out.status_code == 409 and "install.sh" in out.json()["detail"]
    assert client.delete(f"/api/v1/hosts/{host_id}", headers=headers).status_code == 200
    assert db.rows("SELECT id FROM snapshots") == []
