import re
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from nixfence import second_factor

ADMIN = "not-a-default-password-value-123456"
PASSWORD = "a long enough password"


@pytest.fixture
def clock(monkeypatch):
    """Time that only moves when a test says so."""
    class Clock:
        now = time.time()
    monkeypatch.setattr(second_factor.time, "time", lambda: Clock.now)
    return Clock


def login(client, name="admin", password=ADMIN, code=None):
    other = TestClient(client.app, base_url="http://127.0.0.1:8080")
    out = other.post("/api/auth/login", json={"username": name, "password": password, **({"code": code} if code else {})})
    if out.status_code == 200:
        other.headers["X-CSRF-Token"] = out.json()["csrf"]
    return other, out


def turn_on(client, clock, password=ADMIN):
    out = client.post("/api/auth/second-factor", json={"password": password})
    assert out.status_code == 200, out.text
    assert out.json()["qr"].startswith("data:image/svg+xml")
    secret = out.json()["secret"]
    assert client.post("/api/auth/second-factor/confirm", json={"code": code(secret, clock)}).status_code == 200
    clock.now += 30
    return secret


def code(secret, clock):
    return second_factor.code_at(secret, int(clock.now) // 30)


def wrong(secret, clock):
    near = {second_factor.code_at(secret, int(clock.now) // 30 + step) for step in range(-3, 4)}
    return next(value for value in ("000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777")
                if value not in near)


@pytest.fixture
def admin(authenticated):
    client, db, _fake, headers = authenticated
    client.headers.update(headers)
    return client, db


def test_known_codes():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238, appendix B
    for moment, expected in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
        assert second_factor.code_at(secret, moment // 30) == expected


def test_sign_in_needs_password_and_code(admin, clock):
    client, _db = admin
    before, _ = login(client)
    secret = turn_on(client, clock)
    assert before.get("/api/v1/hosts").status_code == 401  # other sessions ended
    assert login(client)[1].status_code == 428
    assert login(client, code=wrong(secret, clock))[1].status_code == 401
    assert login(client, password="not the right password", code=code(secret, clock))[1].status_code == 401
    current = code(secret, clock)
    signed_in, out = login(client, code=current)
    assert out.status_code == 200 and out.json()["second_factor"]
    assert signed_in.get("/api/auth/session").json()["second_factor"]
    assert login(client, code=current)[1].status_code == 401  # each code works once
    clock.now += 90
    assert login(client, code=current)[1].status_code == 401


def test_unfinished_setup_changes_nothing(admin, clock):
    client, _db = admin
    assert client.post("/api/auth/second-factor", json={"password": "wrong password here"}).status_code == 403
    secret = client.post("/api/auth/second-factor", json={"password": ADMIN}).json()["secret"]
    assert client.post("/api/auth/second-factor/confirm", json={"code": wrong(secret, clock)}).status_code == 403
    assert login(client)[1].status_code == 200


def test_cannot_be_replaced_or_removed_without_a_code(admin, clock):
    client, _db = admin
    secret = turn_on(client, clock)
    assert client.post("/api/auth/second-factor", json={"password": ADMIN}).status_code == 409
    assert client.post("/api/auth/second-factor/confirm", json={"code": code(secret, clock)}).status_code == 409
    remove = "/api/auth/second-factor/remove"
    assert client.post(remove, json={"password": ADMIN, "code": wrong(secret, clock)}).status_code == 403
    assert client.post(remove, json={"password": "wrong password here", "code": code(secret, clock)}).status_code == 403
    assert login(client)[1].status_code == 428
    assert client.post(remove, json={"password": ADMIN, "code": code(secret, clock)}).status_code == 200
    assert login(client)[1].status_code == 200


def test_wrong_codes_lock_the_account_from_every_address(admin, clock):
    client, db = admin
    secret = turn_on(client, clock)
    for _ in range(5):
        assert login(client, code=wrong(secret, clock))[1].status_code == 401
    assert login(client, code=code(secret, clock))[1].status_code == 429
    assert db.one("SELECT 1 FROM audit WHERE action='second_factor_locked'")
    clock.now += 901
    assert login(client, code=code(secret, clock))[1].status_code == 200


def test_new_password_file_is_the_way_back_in(environment, clock):
    client, db, _fake, settings = environment
    client.headers["X-CSRF-Token"] = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN}).json()["csrf"]
    turn_on(client, clock)
    settings.admin_password_file.write_text("another-bootstrap-password-123", encoding="utf-8")
    assert login(client, password="another-bootstrap-password-123")[1].status_code == 200
    assert db.one("SELECT 1 FROM audit WHERE action='second_factor_removed'")


def test_administrator_helps_a_user(admin, clock):
    client, db = admin
    ident = client.post("/api/v1/users", json={"name": "ayse", "role": "viewer", "password": PASSWORD}).json()["id"]
    user, _ = login(client, "ayse", PASSWORD)
    turn_on(user, clock, PASSWORD)
    assert [row["second_factor"] for row in client.get("/api/v1/users").json()["items"]] == [False, True]
    assert user.delete(f"/api/v1/users/{ident}/second-factor").status_code == 403
    # A new password alone does not switch it off.
    assert client.put(f"/api/v1/users/{ident}", json={"password": PASSWORD + "2"}).status_code == 200
    assert login(client, "ayse", PASSWORD + "2")[1].status_code == 428
    assert client.delete(f"/api/v1/users/{ident}/second-factor").status_code == 200
    assert login(client, "ayse", PASSWORD + "2")[1].status_code == 200
    assert client.delete(f"/api/v1/users/{ident}").status_code == 200
    assert not db.one("SELECT 1 FROM second_factors")


def test_token_reads_and_never_writes(admin):
    client, db = admin
    out = client.post("/api/v1/tokens", json={"name": "grafana"})
    token = out.json()["token"]
    assert out.status_code == 201 and client.post("/api/v1/tokens", json={"name": "Grafana"}).status_code == 409
    tool = TestClient(client.app, base_url="http://127.0.0.1:8080", headers={"Authorization": f"Bearer {token}"})
    assert tool.get("/api/v1/hosts").status_code == 200 and tool.get("/api/v1/monitoring").status_code == 200
    assert tool.get("/api/auth/session").json()["role"] == "viewer"
    for path in ("/api/v1/users", "/api/v1/tokens", "/api/v1/backup"):
        assert tool.get(path).status_code == 403
    for path, methods in client.app.openapi()["paths"].items():
        for method in set(methods) - {"get"}:
            if path == "/api/auth/login":
                continue
            for headers in ({}, {"X-CSRF-Token": "None"}, {"X-CSRF-Token": ""}):
                out = tool.request(method, re.sub(r"\{\w+\}", "1", path), headers=headers, json={})
                assert (out.status_code, out.json()["detail"]) == (403, "API tokens can only read"), (method, path)
    row = client.get("/api/v1/tokens").json()["items"][0]
    assert row["used_at"] and token not in str(db.rows("SELECT * FROM api_tokens")) + str(db.rows("SELECT * FROM audit"))
    assert client.delete(f"/api/v1/tokens/{row['id']}").status_code == 200
    assert tool.get("/api/v1/hosts").status_code == 401


@pytest.mark.parametrize("value", ["", "Bearer", "Bearer ", "Bearer nope", "Basic YWRtaW46eA==", "Bearer " + "x" * 300])
def test_bad_tokens(admin, value):
    client, _db = admin
    # Even with a valid session: a tool with a wrong token must notice.
    assert client.get("/api/v1/hosts", headers={"Authorization": value}).status_code == 401


def test_backup_has_no_secrets(admin, clock, tmp_path):
    client, _db = admin
    secret = turn_on(client, clock)
    client.post("/api/v1/tokens", json={"name": "grafana"})
    data = client.get("/api/v1/backup").content
    (tmp_path / "copy.sqlite3").write_bytes(data)
    copy = sqlite3.connect(tmp_path / "copy.sqlite3")
    assert not copy.execute("SELECT * FROM second_factors").fetchall() + copy.execute("SELECT * FROM api_tokens").fetchall()
    copy.close()
    assert secret.encode() not in data


def test_password_limit_counts_each_address_behind_a_proxy(environment):
    app = environment[0].app

    def attempt(proxy, forwarded, password="wrong"):
        client = TestClient(ProxyHeadersMiddleware(app, trusted_hosts="172.16.0.0/12"),
                            base_url="http://127.0.0.1:8080", client=(proxy, 5000))
        return client.post("/api/auth/login", json={"username": "admin", "password": password},
                           headers={"X-Forwarded-For": forwarded}).status_code
    # The first entry is what the attacker claims; the last one is what the proxy saw.
    assert [attempt("172.18.0.1", f"10.9.9.{n}, 203.0.113.5") for n in range(6)] == [401] * 5 + [429]
    assert attempt("172.18.0.1", "203.0.113.6", ADMIN) == 200
    # Somebody who does not come through the proxy cannot choose an address.
    assert [attempt("198.51.100.7", f"10.8.8.{n}") for n in range(6)] == [401] * 5 + [429]
