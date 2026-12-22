import sqlite3

import pytest

from nixfence.database import SCHEMA, SCHEMA_VERSION, Database

OLD_KIND = "kind TEXT NOT NULL CHECK (kind IN ('firewall_port', 'selinux_boolean'))"


def test_upgrade_keeps_history_and_accepts_new_kinds(tmp_path):
    path = tmp_path / "db.sqlite3"
    old = sqlite3.connect(path)
    old.executescript(SCHEMA.replace("kind TEXT NOT NULL", OLD_KIND))
    old.execute("INSERT INTO hosts VALUES (1,'web','192.0.2.1',22,'nixfence',1)")
    insert = ("INSERT INTO operations (id,host_id,kind,target,desired,before_runtime,status,expires_at,created_at) "
              "VALUES (?,1,?,'{}','on',0,'confirmed',1,1)")
    old.execute(insert, ("a", "firewall_port"))
    with pytest.raises(sqlite3.IntegrityError):
        old.execute(insert, ("b", "firewall_service"))
    old.commit()
    old.close()

    for _ in range(2):  # opening again must not upgrade again
        db = Database(path)
    assert db.one("SELECT id,status FROM operations") == {"id": "a", "status": "confirmed"}
    db.execute(insert, ("b", "firewall_service"))
    assert db.one("SELECT name FROM hosts") == {"name": "web"}
    assert db.one("PRAGMA user_version") == {"user_version": SCHEMA_VERSION}
    assert db.one("SELECT name FROM sqlite_master WHERE name='operations_host_status'")
    backup = sqlite3.connect(f"{path}.v0.bak")
    assert backup.execute("SELECT count(*) FROM operations").fetchone() == (1,)
    backup.close()


def test_newer_database_is_refused(tmp_path):
    path = tmp_path / "db.sqlite3"
    Database(path).execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    with pytest.raises(RuntimeError, match="newer"):
        Database(path)
