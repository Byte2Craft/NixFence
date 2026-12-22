import csv
import io
import sqlite3

import pytest

from nixfence.database import SCHEMA_VERSION

NEW = "a much better passphrase"


def confirm_port(client, headers, host_id, port):
    out = client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                      json={"zone": "public", "port": port, "allow": True})
    assert out.status_code == 200, out.text
    assert client.post(f"/api/v1/operations/{out.json()['id']}/confirm", headers=headers).status_code == 200


def restore(client, headers, content):
    return client.post("/api/v1/restore", headers=headers, content=content)


def edited(tmp_path, content, *statements):
    path = tmp_path / "edited.sqlite3"
    path.write_bytes(content)
    db = sqlite3.connect(path)
    for statement in statements:
        db.execute(statement)
    db.commit()
    db.close()
    return path.read_bytes()


def test_compare_saved_states(enrolled):
    client, _db, _fake, headers, host_id = enrolled
    confirm_port(client, headers, host_id, 8443)
    items = client.get(f"/api/v1/hosts/{host_id}/snapshots").json()["items"]
    assert [item["reason"].split()[0] for item in items] == ["change", "enrolled"]
    path = f"/api/v1/hosts/{host_id}/snapshots/compare"
    out = client.get(path, params={"old": items[1]["id"], "new": items[0]["id"]}).json()["changes"]
    assert out == [{"item": f"{scope}/public/ports", "added": ["8443/tcp"], "removed": []}
                   for scope in ("permanent", "runtime")]
    assert client.get(path, params={"old": 999, "new": items[0]["id"]}).status_code == 404


def test_backup_and_restore(enrolled):
    client, db, _fake, headers, host_id = enrolled
    confirm_port(client, headers, host_id, 8443)
    out = client.post("/api/auth/password", headers=headers,
                      json={"current": "not-a-default-password-value-123456", "new": NEW})
    assert out.status_code == 200
    stored = db.one("SELECT value FROM settings")["value"]
    backup = client.get("/api/v1/backup").content
    assert stored.encode() not in backup and db.one("SELECT token_hash FROM sessions")["token_hash"].encode() not in backup

    before = {table: db.rows(f"SELECT * FROM {table}") for table in ("hosts", "operations", "snapshots")}
    confirm_port(client, headers, host_id, 9443)
    assert client.delete(f"/api/v1/hosts/{host_id}", headers=headers).status_code == 200
    assert restore(client, {}, backup).status_code == 403  # no CSRF token
    out = restore(client, headers, backup)
    assert out.status_code == 200, out.text
    assert {table: db.rows(f"SELECT * FROM {table}") for table in before} == before
    assert db.one("SELECT value FROM settings")["value"] == stored
    actions = [row["action"] for row in db.rows("SELECT action FROM audit ORDER BY id")]
    assert actions.count("host_enrolled") == 1  # not duplicated
    assert "host_removed" in actions and actions[-1] == "backup_restored"
    assert sorted(path.name for path in db.path.parent.glob("*.tmp")) == []


def test_restore_refusals_change_nothing(enrolled, tmp_path):
    client, db, _fake, headers, host_id = enrolled
    backup = client.get("/api/v1/backup").content
    hosts = db.rows("SELECT * FROM hosts")
    for content, message in [
        (b"not a database", "not a readable"),
        (backup[:5000], "backup"),
        (edited(tmp_path, backup, "DROP TABLE hosts"), "not a NixFence"),
        (edited(tmp_path, backup, f"PRAGMA user_version={SCHEMA_VERSION + 1}"), "newer"),
        (edited(tmp_path, backup, "UPDATE hosts SET address='-oProxyCommand=id'"), "invalid data"),
        (edited(tmp_path, backup, "UPDATE snapshots SET state='x'"), "invalid data"),
        (edited(tmp_path, backup, "PRAGMA foreign_keys=OFF", "UPDATE snapshots SET host_id=77"), "inconsistent"),
    ]:
        out = restore(client, headers, content)
        assert out.status_code == 409 and message in out.json()["detail"], (message, out.text)
        assert db.rows("SELECT * FROM hosts") == hosts and db.latest_snapshot(host_id)
    client.post(f"/api/v1/hosts/{host_id}/changes/firewall", headers=headers,
                json={"zone": "public", "port": 8443, "allow": True})
    out = restore(client, headers, backup)
    assert out.status_code == 409 and "open change" in out.json()["detail"]


def test_restore_of_a_backup_without_saved_states(enrolled, tmp_path):
    client, db, _fake, headers, _host_id = enrolled
    old = edited(tmp_path, client.get("/api/v1/backup").content, "DROP TABLE snapshots", "PRAGMA user_version=0")
    assert restore(client, headers, old).json()["snapshots"] == 0
    assert len(db.rows("SELECT * FROM hosts")) == 1


def test_restore_size_limit(enrolled, monkeypatch):
    client, _db, _fake, headers, _host_id = enrolled
    monkeypatch.setattr("nixfence.api.MAX_BACKUP_BYTES", 10)
    assert restore(client, headers, b"x" * 11).status_code == 413


@pytest.mark.parametrize("path", ["backup", "audit/export", "hosts/1/snapshots"])
def test_exports_need_a_session(environment, path):
    assert environment[0].get(f"/api/v1/{path}").status_code == 401


def test_audit_export(enrolled):
    client, _db, _fake, _headers, _host_id = enrolled
    out = client.get("/api/v1/audit/export")
    rows = list(csv.DictReader(io.StringIO(out.text)))
    assert [row["action"] for row in rows] == ["login_success", "host_enrolled"]
    assert rows[0]["time_utc"].endswith("+00:00") and "192.0.2.12" in rows[1]["detail"]
