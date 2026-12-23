"""Small local SQLite store; it holds password hashes at most, never passwords or private keys."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterator

# Who the audit trail names for what the current request does.
SYSTEM = "system"
ACTOR: ContextVar[str] = ContextVar("actor", default=SYSTEM)

UNRESOLVED = ("staging", "pending", "confirming", "reverting", "needs_review")
SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    address TEXT NOT NULL,
    ssh_port INTEGER NOT NULL,
    ssh_user TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'administrator')),
    salt TEXT NOT NULL,
    hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS second_factors (
    account INTEGER PRIMARY KEY,
    secret TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    last_step INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    locked_until INTEGER NOT NULL,
    file TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_failures (
    address TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL,
    locked_until INTEGER NOT NULL,
    last_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    desired TEXT NOT NULL,
    before_runtime INTEGER NOT NULL,
    before_permanent INTEGER,
    status TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    reason TEXT NOT NULL,
    state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_checks (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    checked_at INTEGER NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL,
    reported TEXT
);
CREATE TABLE IF NOT EXISTS reported_operations (
    operation_id TEXT PRIMARY KEY REFERENCES operations(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS host_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS group_members (
    group_id INTEGER NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, host_id)
);
CREATE TABLE IF NOT EXISTS rollouts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    group_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    desired TEXT NOT NULL,
    seconds INTEGER NOT NULL,
    status TEXT NOT NULL,
    canary_staged INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rollout_hosts (
    rollout_id INTEGER NOT NULL REFERENCES rollouts(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    status TEXT NOT NULL,
    operation_id TEXT,
    detail TEXT NOT NULL DEFAULT '',
    claimed_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (rollout_id, host_id)
);
CREATE TABLE IF NOT EXISTS change_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    requester_id INTEGER NOT NULL,
    requested_by TEXT NOT NULL,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    group_id INTEGER,
    host_ids TEXT NOT NULL,
    operation TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_by TEXT,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    host_id INTEGER,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS operations_host_status ON operations(host_id, status);
"""


SCHEMA_VERSION = 2
KEEP_SNAPSHOTS = 100  # per host


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            self._upgrade(db)
            db.executescript(SCHEMA)
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            db.execute("PRAGMA journal_mode=WAL")

    def _upgrade(self, db: sqlite3.Connection) -> None:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError("The database was created by a newer NixFence version")
        existing = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='operations'").fetchone()
        if version == SCHEMA_VERSION or not existing:
            return
        backup = sqlite3.connect(f"{self.path}.v{version}.bak")
        with backup:
            db.backup(backup)
        backup.close()
        db.execute("BEGIN IMMEDIATE")
        if version < 1:
            self._allow_new_kinds(db)
        # 1 -> 2: sessions belong to a user. Everyone signs in again. Older releases refuse
        # this version, because they would treat every session as the administrator's.
        db.execute("DROP TABLE IF EXISTS sessions")
        db.execute("DROP TABLE IF EXISTS login_failures")
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        db.commit()

    @staticmethod
    def _allow_new_kinds(db: sqlite3.Connection) -> None:
        """0 -> 1: operations no longer limit "kind" to the two kinds the first betas knew."""
        db.execute("ALTER TABLE operations RENAME TO operations_old")
        db.execute("DROP INDEX IF EXISTS operations_host_status")
        table = next(part for part in SCHEMA.split(";") if "TABLE IF NOT EXISTS operations" in part)
        db.execute(table)
        columns = ("id,host_id,kind,target,desired,before_runtime,before_permanent,"
                   "status,expires_at,created_at,detail")
        db.execute(f"INSERT INTO operations ({columns}) SELECT {columns} FROM operations_old")
        db.execute("DROP TABLE operations_old")

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def rows(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [dict(row) for row in db.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict[str, Any] | None:
        rows = self.rows(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self.connect() as db:
            return db.execute(sql, params).lastrowid

    def audit(self, action: str, *, host_id: int | None = None, detail: dict | None = None) -> None:
        self.execute("INSERT INTO audit (created_at, actor, action, host_id, detail) VALUES (?,?,?,?,?)",
                     (int(time.time()), ACTOR.get(), action, host_id, json.dumps(detail or {}, sort_keys=True)))

    def unresolved(self, host_id: int) -> bool:
        return self.one(f"SELECT id FROM operations WHERE host_id=? AND status IN {UNRESOLVED}",
                        (host_id,)) is not None

    def latest_snapshot(self, host_id: int) -> dict[str, Any] | None:
        return self.one("SELECT * FROM snapshots WHERE host_id=? ORDER BY id DESC LIMIT 1", (host_id,))

    def add_snapshot(self, host_id: int, reason: str, state: dict) -> int:
        with self.connect() as db:
            ident = db.execute("INSERT INTO snapshots (host_id,created_at,reason,state) VALUES (?,?,?,?)",
                               (host_id, int(time.time()), reason, json.dumps(state, sort_keys=True))).lastrowid
            db.execute("DELETE FROM snapshots WHERE host_id=? AND id NOT IN "
                       "(SELECT id FROM snapshots WHERE host_id=? ORDER BY id DESC LIMIT ?)",
                       (host_id, host_id, KEEP_SNAPSHOTS))
        return ident

    def groups(self) -> list[dict[str, Any]]:
        groups = self.rows("SELECT id,name FROM host_groups ORDER BY name")
        members = self.rows("SELECT group_id,host_id FROM group_members ORDER BY host_id")
        return [{**group, "host_ids": [m["host_id"] for m in members if m["group_id"] == group["id"]]}
                for group in groups]

    def save_group(self, group_id: int | None, name: str, host_ids: list[int]) -> int:
        """Raises sqlite3.IntegrityError for a duplicate name or an unknown host."""
        with self.connect() as db:
            if group_id is None:
                group_id = db.execute("INSERT INTO host_groups (name) VALUES (?)", (name,)).lastrowid
            else:
                db.execute("UPDATE host_groups SET name=? WHERE id=?", (name, group_id))
                db.execute("DELETE FROM group_members WHERE group_id=?", (group_id,))
            db.executemany("INSERT INTO group_members (group_id,host_id) VALUES (?,?)",
                           [(group_id, host_id) for host_id in sorted(set(host_ids))])
        return group_id

    def remove_host(self, host_id: int, *, force: bool = False) -> None:
        """Forget a host and its operations. The audit trail is kept."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(f"SELECT id FROM operations WHERE host_id=? AND status IN {UNRESOLVED}",
                                (host_id,)).fetchone()
            if active and not force:
                raise ValueError(f"Host has an unresolved operation: {active['id']}")
            db.execute("DELETE FROM operations WHERE host_id=?", (host_id,))
            db.execute("DELETE FROM hosts WHERE id=?", (host_id,))

    def lock_host(self, host_id: int, record: dict) -> None:
        """Atomically prevent concurrent operations on one host."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(
                f"SELECT id FROM operations WHERE host_id=? AND status IN {UNRESOLVED}",
                (host_id,),
            ).fetchone()
            if active:
                raise ValueError(f"Host has an unresolved operation: {active['id']}")
            db.execute(
                """INSERT INTO operations (id,host_id,kind,target,desired,before_runtime,before_permanent,
                   status,expires_at,created_at,detail) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (record["id"], host_id, record["kind"], record["target"], record["desired"],
                 int(record["before_runtime"]), record.get("before_permanent"), "staging",
                 record["expires_at"], int(time.time()), ""),
            )
