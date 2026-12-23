"""Back up and restore hosts, groups, changes, saved states and the audit trail.

A backup is a SQLite file without users, passwords, sessions or keys. Restoring reads known
columns from it instead of replacing the database file, so an uploaded file cannot
bring in its own schema, and users and passwords stay as they are.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .database import SCHEMA_VERSION, UNRESOLVED, Database
from .ssh import Host

_COLUMNS = {
    "hosts": ("id", "name", "address", "ssh_port", "ssh_user", "created_at"),
    "host_groups": ("id", "name"),
    "group_members": ("group_id", "host_id"),
    "operations": ("id", "host_id", "kind", "target", "desired", "before_runtime", "before_permanent",
                   "status", "expires_at", "created_at", "detail"),
    "snapshots": ("id", "host_id", "created_at", "reason", "state"),
    "audit": ("created_at", "actor", "action", "host_id", "detail"),
}


class BackupError(ValueError):
    """The backup cannot be restored; nothing was changed."""


def write_backup(db: Database, path: Path) -> None:
    with db.connect() as source, closing(sqlite3.connect(path)) as copy:
        source.backup(copy)
        copy.execute("PRAGMA journal_mode=DELETE")
        for table in ("settings", "sessions", "login_failures", "users", "change_requests", "host_checks",
                      "reported_operations", "second_factors", "api_tokens"):
            copy.execute(f"DELETE FROM {table}")
        copy.commit()
        copy.execute("VACUUM")  # deleted rows would otherwise stay readable in the file


def restore_backup(db: Database, path: Path) -> dict[str, int]:
    rows = _read(path)
    with db.connect() as live, closing(sqlite3.connect(f"{db.path}.before-restore.bak")) as previous:
        live.backup(previous)
    with db.connect() as live:
        live.execute("BEGIN IMMEDIATE")
        if live.execute(f"SELECT 1 FROM operations WHERE status IN {UNRESOLVED}").fetchone():
            raise BackupError("Confirm or revert every open change before restoring a backup")
        if live.execute("SELECT 1 FROM rollouts WHERE status='active'").fetchone():
            raise BackupError("Finish or cancel the current rollout before restoring a backup")
        # The audit trail only grows: a restore must not remove what happened here.
        audit = [tuple(row) for row in live.execute(f"SELECT {','.join(_COLUMNS['audit'])} FROM audit ORDER BY id")]
        known = set(audit)
        rows["audit"] = sorted(audit + [row for row in rows["audit"] if row not in known], key=lambda row: row[0])
        for table in ("change_requests", "rollouts", "host_groups", "operations", "snapshots", "hosts", "audit"):
            live.execute(f"DELETE FROM {table}")
        try:
            for table, columns in _COLUMNS.items():
                live.executemany(f"INSERT INTO {table} ({','.join(columns)}) "
                                 f"VALUES ({','.join('?' * len(columns))})", rows[table])
        except sqlite3.Error as exc:
            raise BackupError(f"The backup is inconsistent: {exc}") from exc
    return {table: len(rows[table]) for table in ("hosts", "operations", "snapshots")}


def _read(path: Path) -> dict[str, list[tuple]]:
    try:
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as source:
            source.execute("PRAGMA trusted_schema=OFF")
            if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupError("The backup file is damaged")
            if source.execute("PRAGMA user_version").fetchone()[0] > SCHEMA_VERSION:
                raise BackupError("The backup was created by a newer NixFence version")
            tables = {row[0] for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"hosts", "operations", "audit"} <= tables:
                raise BackupError("This is not a NixFence backup")
            # Older backups have no saved states or groups.
            rows = {table: source.execute(f"SELECT {','.join(columns)} FROM {table}").fetchall()
                    if table in tables else [] for table, columns in _COLUMNS.items()}
    except sqlite3.Error as exc:
        raise BackupError("This is not a readable NixFence backup") from exc
    try:
        for ident, name, address, port, user, _created in rows["hosts"]:
            Host(ident, name, address, port, user).validate()
        for documents in ([row[3] for row in rows["operations"]], [row[4] for row in rows["snapshots"]]):
            if not all(isinstance(json.loads(document), dict) for document in documents):
                raise ValueError("unexpected content")
        if not all(isinstance(row[0], int) for row in rows["audit"]):
            raise ValueError("unexpected audit time")
    except (TypeError, ValueError) as exc:
        raise BackupError(f"The backup contains invalid data: {exc}") from exc
    return rows
