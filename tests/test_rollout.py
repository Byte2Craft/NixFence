import json

import pytest
from conftest import FakeHost, create_app
from fastapi.testclient import TestClient

from nixfence.remote import ALREADY_SET

PORT = {"zone": "public", "port": 8443, "allow": True}
OPEN = {False: {"8443/tcp"}, True: {"8443/tcp"}}
CLOSED = {False: set(), True: set()}


@pytest.fixture
def fleet(environment, tmp_path):
    """Four enrolled hosts in one group, each with its own simulated state."""
    _client, db, _fake, settings = environment
    names = ["a", "b", "c", "d"]
    fakes = {name: FakeHost(tmp_path / f"fleet-{name}") for name in names}
    client = TestClient(create_app(settings, db=db, ssh_factory=lambda h: fakes[h.name]),
                        base_url="http://127.0.0.1:8080")
    csrf = client.post("/api/auth/login", json={"username": "admin", "password":
                       "not-a-default-password-value-123456"}).json()["csrf"]
    client.headers.update({"X-CSRF-Token": csrf})
    ids = {}
    for name in names:
        out = client.post("/api/v1/hosts", json={"name": name, "address": "192.0.2.12", "ssh_user": "nixfence"})
        ids[name] = out.json()["id"]
    group = client.post("/api/v1/groups", json={"name": "web", "host_ids": list(ids.values())}).json()["id"]
    return client, db, fakes, ids, group


def start(client, group, first, change=PORT):
    return client.post("/api/v1/rollouts", json={"group_id": group, "first_host_id": first, "change": change})


def states(rollout):
    return {host["name"]: host["status"] for host in rollout["hosts"]}


def confirm_first(client, rollout):
    operation = next(host["operation_id"] for host in rollout["hosts"] if host["status"] == "staged")
    assert client.post(f"/api/v1/operations/{operation}/confirm").status_code == 200


def test_rollout_waits_for_the_first_host(fleet):
    client, db, fakes, ids, group = fleet
    fakes["c"].ports = {False: {"8443/tcp"}, True: {"8443/tcp"}}
    out = start(client, group, ids["b"])
    assert out.status_code == 201, out.text
    rollout = out.json()
    assert rollout["phase"] == "canary" and [host["name"] for host in rollout["hosts"]] == ["b", "a", "c", "d"]
    step = f"/api/v1/rollouts/{rollout['id']}/next"
    assert client.post(step).status_code == 409
    assert fakes["a"].ports == CLOSED and fakes["b"].ports[False] == {"8443/tcp"}
    assert start(client, group, ids["a"]).status_code == 409  # its change is still open

    confirm_first(client, rollout)
    assert states(client.post(step).json()) == {"b": "confirmed", "a": "confirmed", "c": "waiting", "d": "waiting"}
    assert fakes["d"].ports == CLOSED
    assert states(client.post(step).json())["c"] == "unchanged"
    out = client.post(step).json()
    assert out["phase"] == "done"
    assert all(fake.ports == OPEN and not fake.timers for fake in fakes.values())
    assert client.post(step).status_code == 409
    for host_id in ids.values():  # a rollout is not an outside change
        if host_id != ids["c"]:
            assert client.get(f"/api/v1/hosts/{host_id}/drift").json()["changes"] == []
    actions = [row["action"] for row in db.rows("SELECT action FROM audit")]
    assert "rollout_started" in actions and "rollout_done" in actions


@pytest.mark.parametrize("breaks", ["stage", "confirm"])
def test_first_failure_stops_the_rollout(fleet, breaks):
    client, _db, fakes, ids, group = fleet
    rollout = start(client, group, ids["a"]).json()
    confirm_first(client, rollout)
    if breaks == "stage":
        fakes["b"].fail = lambda args: args[0] == "systemd-run"
    else:
        fakes["b"].fail = lambda args: "--permanent" in args and args[-1].startswith("--add")
    step = f"/api/v1/rollouts/{rollout['id']}/next"
    out = client.post(step).json()
    assert out["phase"] == "stopped"
    assert states(out) == {"a": "confirmed", "b": "failed", "c": "waiting", "d": "waiting"}
    assert next(host for host in out["hosts"] if host["name"] == "b")["detail"]
    assert client.post(step).status_code == 409
    assert fakes["c"].ports == CLOSED and fakes["d"].ports == CLOSED

    if breaks == "stage":  # a new rollout skips what is done and tries the rest again
        fakes["b"].fail = lambda args: False
        assert "open change" in start(client, group, ids["a"]).json()["detail"]
        failed = next(host["operation_id"] or op["id"] for host in out["hosts"] if host["name"] == "b"
                      for op in client.get("/api/v1/operations").json()["items"] if op["host_id"] == ids["b"])
        assert client.post(f"/api/v1/operations/{failed}/verify").status_code == 200
        out = start(client, group, ids["a"]).json()
        assert out["phase"] == "canary"
        assert states(out) == {"a": "unchanged", "b": "staged", "c": "waiting", "d": "waiting"}


def test_reverted_first_host_stops_the_rollout(fleet):
    client, _db, fakes, ids, group = fleet
    rollout = start(client, group, ids["a"]).json()
    assert client.post(f"/api/v1/operations/{rollout['hosts'][0]['operation_id']}/revert").status_code == 200
    assert client.get("/api/v1/rollouts").json()["items"][0]["phase"] == "stopped"
    assert client.post(f"/api/v1/rollouts/{rollout['id']}/next").status_code == 409
    assert all(fake.ports == CLOSED for fake in fakes.values())


def test_removed_first_host_stops_the_rollout(fleet):
    client, _db, fakes, ids, group = fleet
    rollout = start(client, group, ids["a"]).json()
    assert client.delete(f"/api/v1/hosts/{ids['a']}?force=true").status_code == 200
    assert client.post(f"/api/v1/rollouts/{rollout['id']}/next").status_code == 409
    assert client.get("/api/v1/rollouts").json()["items"][0]["phase"] == "stopped"
    assert fakes["b"].ports == CLOSED


def test_nothing_to_do_and_cancel(fleet):
    client, _db, fakes, ids, group = fleet
    out = start(client, group, ids["a"], {"name": "nis_enabled", "enabled": True}).json()
    assert out["phase"] == "done" and set(states(out).values()) == {"unchanged"}
    out = start(client, group, ids["a"], {"zone": "public", "service": "https", "allow": True}).json()
    confirm_first(client, out)
    assert client.post(f"/api/v1/rollouts/{out['id']}/cancel").json()["phase"] == "cancelled"
    assert client.post(f"/api/v1/rollouts/{out['id']}/next").status_code == 409
    assert "https" not in fakes["b"].rules["service"][False]


def test_interrupted_host_is_not_changed_twice(fleet):
    client, db, _fakes, ids, group = fleet
    rollout = start(client, group, ids["a"]).json()
    confirm_first(client, rollout)
    db.execute("UPDATE rollout_hosts SET status='running', claimed_at=strftime('%s') WHERE host_id=?", (ids["b"],))
    step = f"/api/v1/rollouts/{rollout['id']}/next"
    assert "right now" in client.post(step).json()["detail"]
    db.execute("UPDATE rollout_hosts SET claimed_at=0")
    assert client.post(step).status_code == 409
    assert client.get("/api/v1/rollouts").json()["items"][0]["phase"] == "stopped"


def test_groups(fleet):
    client, db, _fakes, ids, group = fleet
    path = f"/api/v1/groups/{group}"
    assert client.post("/api/v1/groups", json={"name": "web", "host_ids": []}).status_code == 409
    assert client.post("/api/v1/groups", json={"name": "x", "host_ids": [99]}).status_code == 409
    assert client.post("/api/v1/groups", json={"name": "<b>", "host_ids": []}).status_code == 422
    assert client.put(path, json={"name": "db", "host_ids": [ids["a"], ids["a"], ids["b"]]}).status_code == 200
    assert start(client, group, ids["c"]).status_code == 409  # not a member
    backup = client.get("/api/v1/backup").content
    client.delete(f"/api/v1/hosts/{ids['a']}")
    assert client.get("/api/v1/groups").json()["items"] == [{"id": group, "name": "db", "host_ids": [ids["b"]]}]
    assert client.delete(path).status_code == 200
    assert client.post("/api/v1/restore", content=backup).status_code == 200
    assert client.get("/api/v1/groups").json()["items"][0]["host_ids"] == [ids["a"], ids["b"]]


def test_helper_wording(fleet):
    _client, _db, fakes, _ids, _group = fleet
    out = fakes["a"].sudo("/usr/local/libexec/nixfence-helper", "stage-service", "0" * 32, "60", "public", "ssh", "on",
                          expect=(2,))
    assert json.loads(out.stdout)["error"] == ALREADY_SET
