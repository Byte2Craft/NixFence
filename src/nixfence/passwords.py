"""Who may sign in: the built-in administrator and the users added in the panel.

The built-in administrator has the password of the bootstrap file, or a hash set from
the panel that applies until that file changes. Writing a new password to the file is
therefore the way back in when the panel password is lost. This account always exists.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from .config import Settings
from .database import Database

ROLES = ("viewer", "operator", "administrator")  # each role may do everything the previous ones may
_KEY = "admin_password"


def _hash(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), n=2**15, r=8, p=1,
                          maxmem=64 * 1024 * 1024).hex()


def new_hash(password: str) -> tuple[str, str]:
    salt = secrets.token_hex(16)
    return salt, _hash(password, salt)


def built_in(settings: Settings) -> dict:
    return {"id": None, "name": settings.admin_user, "role": "administrator"}


def authenticate(db: Database, settings: Settings, name: str, password: str) -> dict | None:
    """The user with this name and password."""
    if name == settings.admin_user:
        return built_in(settings) if _built_in_matches(db, settings, password) else None
    row = db.one("SELECT * FROM users WHERE name=?", (name,))
    # Spend the same time on unknown names, so the answer does not tell which names exist.
    matches = secrets.compare_digest(_hash(password, row["salt"] if row else "00" * 16),
                                     row["hash"] if row else "")
    return {key: row[key] for key in ("id", "name", "role")} if row and matches else None


def _built_in_matches(db: Database, settings: Settings, password: str) -> bool:
    from_file = settings.admin_password()
    row = db.one("SELECT value FROM settings WHERE key=?", (_KEY,))
    if row:
        stored = json.loads(row["value"])
        if secrets.compare_digest(_hash(from_file, stored["salt"]), stored["file"]):
            return secrets.compare_digest(_hash(password, stored["salt"]), stored["hash"])
    return secrets.compare_digest(hashlib.sha256(password.encode("utf-8")).digest(),
                                  hashlib.sha256(from_file.encode("utf-8")).digest())


def set_password(db: Database, settings: Settings, user_id: int | None, password: str) -> None:
    salt, hashed = new_hash(password)
    if user_id is not None:
        db.execute("UPDATE users SET salt=?, hash=? WHERE id=?", (salt, hashed, user_id))
        return
    value = {"salt": salt, "hash": hashed, "file": _hash(settings.admin_password(), salt)}
    db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (_KEY, json.dumps(value)))


def file_mark(settings: Settings) -> str:
    """Recognises the current bootstrap password without storing it."""
    return ":".join(new_hash(settings.admin_password()))


def file_unchanged(settings: Settings, mark: str) -> bool:
    salt, _, hashed = mark.partition(":")
    return secrets.compare_digest(_hash(settings.admin_password(), salt), hashed)
