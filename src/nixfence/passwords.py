"""Administrator password: the bootstrap file, or a hash set from the panel.

A password set in the panel applies until the bootstrap file changes, so writing a
new password to that file is the way back in when the panel password is lost.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from .config import Settings
from .database import Database

_KEY = "admin_password"


def _hash(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), n=2**15, r=8, p=1,
                          maxmem=64 * 1024 * 1024).hex()


def password_matches(db: Database, settings: Settings, password: str) -> bool:
    from_file = settings.admin_password()
    row = db.one("SELECT value FROM settings WHERE key=?", (_KEY,))
    if row:
        stored = json.loads(row["value"])
        if secrets.compare_digest(_hash(from_file, stored["salt"]), stored["file"]):
            return secrets.compare_digest(_hash(password, stored["salt"]), stored["hash"])
    return secrets.compare_digest(hashlib.sha256(password.encode("utf-8")).digest(),
                                  hashlib.sha256(from_file.encode("utf-8")).digest())


def set_password(db: Database, settings: Settings, password: str) -> None:
    salt = secrets.token_hex(16)
    value = {"salt": salt, "hash": _hash(password, salt), "file": _hash(settings.admin_password(), salt)}
    db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (_KEY, json.dumps(value)))
