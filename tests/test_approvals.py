import time

import pytest
from test_users import PORT, sign_in, team  # noqa: F401


@pytest.fixture
def approving(team):  # noqa: F811
    client, db, host_id, _ids = team
    assert client.put("/api/v1/settings", json={"require_approval": True}).json() == {"require_approval": True}
    operator, _ = sign_in(client, "the-operator")
    return client, operator, db, f"/api/v1/hosts/{host_id}/changes/firewall", host_id


def test_needs_a_second_person(enrolled):
    client, _db, _fake, headers, _host_id = enrolled
    out = client.put("/api/v1/settings", headers=headers, json={"require_approval": True})
    assert out.status_code == 409 and "second user" in out.json()["detail"]
    assert client.get("/api/v1/settings").json() == {"require_approval": False}


def test_change_waits_for_somebody_else(approving):
    client, operator, db, path, _host_id = approving
    asked = operator.post(path, json=PORT).json()
    assert asked["status"] == "awaiting_approval"
    assert client.get("/api/v1/operations").json()["items"] == []
    url = f"/api/v1/requests/{asked['request_id']}"
    own = operator.post(f"{url}/approve")
    assert own.status_code == 409 and "Somebody else" in own.json()["detail"]
    viewer, _ = sign_in(client, "the-viewer")
    assert viewer.post(f"{url}/approve").status_code == 403
    assert [row["own"] for row in operator.get("/api/v1/requests").json()["items"]] == [True]
    staged = client.post(f"{url}/approve")
    assert staged.status_code == 200 and staged.json()["status"] == "pending", staged.text
    assert client.post(f"{url}/approve").status_code == 409
    assert operator.post(f"/api/v1/operations/{staged.json()['id']}/confirm").status_code == 200
    row = client.get("/api/v1/requests").json()["items"][0]
    assert (row["status"], row["requested_by"], row["decided_by"], row["own"]) == (
        "approved", "the-operator", "admin", False)
    actors = {row["action"]: row["actor"] for row in db.rows("SELECT action,actor FROM audit")}
    assert (actors["change_requested"], actors["request_approved"]) == ("the-operator", "admin")


@pytest.mark.parametrize("who,status", [("operator", "withdrawn"), ("admin", "rejected")])
def test_closed_requests_cannot_be_approved(approving, who, status):
    client, operator, _db, path, _host_id = approving
    url = f"/api/v1/requests/{operator.post(path, json=PORT).json()['request_id']}"
    assert (operator if who == "operator" else client).post(f"{url}/reject").status_code == 200
    assert client.get("/api/v1/requests").json()["items"][0]["status"] == status
    assert client.post(f"{url}/approve").status_code == 409
    assert client.get("/api/v1/operations").json()["items"] == []


def test_requests_expire(approving):
    client, operator, db, path, _host_id = approving
    ident = operator.post(path, json=PORT).json()["request_id"]
    db.execute("UPDATE change_requests SET created_at=?", (int(time.time()) - 25 * 3600,))
    out = client.post(f"/api/v1/requests/{ident}/approve")
    assert out.status_code == 409 and "expired" in out.json()["detail"]


def test_requester_who_was_removed_is_not_the_built_in_administrator(approving):
    client, operator, db, path, _host_id = approving
    ident = operator.post(path, json=PORT).json()["request_id"]
    user = db.one("SELECT id FROM users WHERE name='the-operator'")["id"]
    assert client.delete(f"/api/v1/users/{user}").status_code == 200
    assert client.post(f"/api/v1/requests/{ident}/approve").status_code == 200


def test_group_request(approving):
    client, operator, _db, _path, host_id = approving
    group = client.post("/api/v1/groups", json={"name": "web", "host_ids": [host_id]}).json()["id"]
    body = {"group_id": group, "first_host_id": host_id, "change": PORT}
    ident = operator.post("/api/v1/rollouts", json=body).json()["request_id"]
    assert client.get("/api/v1/rollouts").json()["items"] == []
    client.put(f"/api/v1/groups/{group}", json={"name": "web", "host_ids": []})
    out = client.post(f"/api/v1/requests/{ident}/approve")
    assert out.status_code == 409 and "group has changed" in out.json()["detail"]
    client.put(f"/api/v1/groups/{group}", json={"name": "web", "host_ids": [host_id]})
    ident = operator.post("/api/v1/rollouts", json=body).json()["request_id"]
    assert client.post(f"/api/v1/requests/{ident}/approve").json()["phase"] == "canary"


def test_approved_change_that_the_host_refuses(approving):
    client, operator, _db, path, _host_id = approving
    ident = operator.post(path, json={**PORT, "port": 22, "allow": False}).json()["request_id"]
    assert client.post(f"/api/v1/requests/{ident}/approve").status_code == 409
    row = client.get("/api/v1/requests").json()["items"][0]
    assert row["status"] == "failed" and "SSH" in row["detail"]


def test_backup_has_no_requests(approving):
    client, operator, db, path, _host_id = approving
    operator.post(path, json=PORT)
    data = client.get("/api/v1/backup").content
    assert client.post("/api/v1/restore", content=data).status_code == 200
    assert db.rows("SELECT * FROM change_requests") == []
    assert client.get("/api/v1/settings").json() == {"require_approval": True}
