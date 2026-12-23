import sqlite3

import pytest
from fastapi.testclient import TestClient

from nixfence.database import SCHEMA_VERSION, Database

PASSWORD = "a long enough password"
PORT = {"zone": "public", "port": 8443, "protocol": "tcp", "allow": True}


def sign_in(client, name, password=PASSWORD):
    other = TestClient(client.app, base_url="http://127.0.0.1:8080")
    out = other.post("/api/auth/login", json={"username": name, "password": password})
    if out.status_code != 200:
        return other, out.status_code
    other.headers.update({"X-CSRF-Token": out.json()["csrf"], "Origin": "http://127.0.0.1:8080"})
    return other, out.json()["role"]


@pytest.fixture
def team(enrolled):
    """The built-in administrator and one user for each role."""
    client, db, _fake, headers, host_id = enrolled
    client.headers.update(headers)
    ids = {}
    for role in ("viewer", "operator", "administrator"):
        out = client.post("/api/v1/users", json={"name": f"the-{role}", "role": role, "password": PASSWORD})
        assert out.status_code == 201, out.text
        ids[role] = out.json()["id"]
    return client, db, host_id, ids


def test_every_write_is_limited_by_role(team):
    client, _db, _host_id, _ids = team
    everyone = {("POST", "/api/auth/login"), ("POST", "/api/auth/logout"), ("POST", "/api/auth/password"),
                ("POST", "/api/auth/second-factor"), ("POST", "/api/auth/second-factor/confirm"),
                ("POST", "/api/auth/second-factor/remove"),
                ("POST", "/api/v1/hosts/{host_id}/policy/preview"), ("POST", "/api/v1/policies/analyze")}
    operator_only = {path for path in client.app.openapi()["paths"]
                     if any(part in path for part in ("/changes/", "/drift/accept", "/rollouts", "/operations", "/requests"))}
    refused = {"viewer": set(), "operator": set()}
    routes = {(method.upper(), path) for path, methods in client.app.openapi()["paths"].items() for method in methods}
    for role, found in refused.items():
        user, _ = sign_in(client, f"the-{role}")
        for method, path in routes - everyone:
            url = path.replace("{", "").replace("}", "")
            for name in ("host_id", "group_id", "rollout_id", "user_id", "operation_id", "request_id"):
                url = url.replace(name, "999")
            if user.request(method, url).status_code == 403:
                found.add((method, path))
    writes = {(method, path) for method, path in routes - everyone if method != "GET"}
    admin_reads = {("GET", "/api/v1/users"), ("GET", "/api/v1/backup"), ("GET", "/api/v1/tokens")}
    assert refused["viewer"] == writes | admin_reads
    assert refused["operator"] == {item for item in writes if item[1] not in operator_only} | admin_reads


def test_audit_names_the_user(team):
    client, db, host_id, _ids = team
    operator, role = sign_in(client, "the-operator")
    assert role == "operator"
    staged = operator.post(f"/api/v1/hosts/{host_id}/changes/firewall", json=PORT)
    assert staged.status_code == 200, staged.text
    assert client.post(f"/api/v1/operations/{staged.json()['id']}/confirm").status_code == 200
    actors = {row["action"]: row["actor"] for row in db.rows("SELECT action,actor FROM audit")}
    assert (actors["change_staged"], actors["change_confirmed"]) == ("the-operator", "admin")
    assert "the-operator,change_staged" in client.get("/api/v1/audit/export").text


def test_role_change_removal_and_reset_apply_at_once(team):
    client, _db, host_id, ids = team
    path = f"/api/v1/hosts/{host_id}/changes/firewall"
    operator, _ = sign_in(client, "the-operator")
    url = f"/api/v1/users/{ids['operator']}"
    assert client.put(url, json={"role": "viewer"}).status_code == 200
    assert operator.get("/api/auth/session").json()["role"] == "viewer"
    assert operator.post(path, json=PORT).status_code == 403
    assert client.put(url, json={"password": "another long password"}).status_code == 200
    assert operator.get("/api/v1/hosts").status_code == 401
    assert sign_in(client, "the-operator")[1] == 401
    operator, role = sign_in(client, "the-operator", "another long password")
    assert role == "viewer"
    assert client.delete(url).status_code == 200
    assert operator.get("/api/v1/hosts").status_code == 401
    assert sign_in(client, "the-operator", "another long password")[1] == 401


def test_own_password_and_own_account(team):
    client, db, _host_id, ids = team
    admin, _ = sign_in(client, "the-administrator")
    second, _ = sign_in(client, "the-administrator")
    out = admin.post("/api/auth/password", json={"current": PASSWORD, "new": "my own new password"})
    assert out.status_code == 200
    assert second.get("/api/v1/hosts").status_code == 401
    assert admin.get("/api/v1/hosts").status_code == client.get("/api/v1/hosts").status_code == 200
    assert sign_in(client, "the-administrator", "my own new password")[1] == "administrator"
    own = f"/api/v1/users/{ids['administrator']}"
    assert admin.put(own, json={"role": "viewer"}).status_code == admin.delete(own).status_code == 409
    assert "password" not in str(db.rows("SELECT detail FROM audit WHERE action='user_added'"))


@pytest.mark.parametrize("name,code", [("admin", 409), ("Admin", 409), ("system", 409), ("THE-VIEWER", 409),
                                       ("a b", 422), ("", 422)])
def test_names(team, name, code):
    client = team[0]
    data = {"name": name, "role": "viewer", "password": PASSWORD}
    assert client.post("/api/v1/users", json=data).status_code == code


def test_signing_in_does_not_reset_the_guard(team):
    client = team[0]
    for _ in range(4):
        assert sign_in(client, "admin", "wrong")[1] == 401
    assert sign_in(client, "the-viewer")[1] == "viewer"
    assert sign_in(client, "admin", "wrong")[1] == 401
    assert sign_in(client, "the-viewer")[1] == 429


def test_backup_has_no_users_and_restore_keeps_them(team, tmp_path):
    client, db, _host_id, _ids = team
    data = client.get("/api/v1/backup").content
    path = tmp_path / "copy.sqlite3"
    path.write_bytes(data)
    copy = sqlite3.connect(path)
    assert copy.execute("SELECT count(*) FROM users").fetchone() == (0,)
    copy.close()
    assert b"the-viewer" not in data.replace(b'"name": "the-viewer"', b"")  # the audit trail names users
    assert client.post("/api/v1/restore", content=data).status_code == 200
    assert len(db.rows("SELECT id FROM users")) == 3


def test_upgrade_from_one_administrator(tmp_path):
    path = tmp_path / "db.sqlite3"
    db = Database(path)
    db.execute("INSERT INTO hosts VALUES (1,'web','192.0.2.1',22,'nixfence',1)")
    with db.connect() as live:
        live.executescript("DROP TABLE sessions; DROP TABLE login_failures; DROP TABLE users;"
                           "CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, csrf_token TEXT, expires_at INTEGER);"
                           "INSERT INTO sessions VALUES ('old','x',9999999999); PRAGMA user_version=1;")
    db = Database(path)
    assert db.rows("SELECT user_id FROM sessions") == [] and db.rows("SELECT * FROM users") == []
    assert db.one("SELECT name FROM hosts") == {"name": "web"}
    assert db.one("PRAGMA user_version") == {"user_version": SCHEMA_VERSION}
    assert (tmp_path / "db.sqlite3.v1.bak").exists()
