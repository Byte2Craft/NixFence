"""Codes from an authenticator app as a second step after the password (TOTP, RFC 6238).

Each code works once. Wrong codes are counted per account, whatever address they come
from; only somebody who knows the password can get that far, so nobody else can lock an
account this way.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from urllib.parse import quote, urlencode

import segno

from .config import Settings
from .database import Database
from .passwords import file_mark, file_unchanged

BUILT_IN = 0  # user ids start at 1
_STEP = 30  # seconds
_TRIES, _LOCK = 5, 900


class Locked(RuntimeError):
    """Too many wrong codes for this account."""


def account(user_id: int | None) -> int:
    return BUILT_IN if user_id is None else user_id


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def enabled(db: Database, settings: Settings, user_id: int | None) -> bool:
    """Whether this account needs a code. A new bootstrap password file ends it for the built-in
    administrator: that is the way back in when the authenticator app is lost."""
    row = db.one("SELECT enabled,file FROM second_factors WHERE account=?", (account(user_id),))
    if not row or not row["enabled"]:
        return False
    if user_id is None and not file_unchanged(settings, row["file"]):
        remove(db, None)
        db.audit("second_factor_removed", detail={"name": settings.admin_user, "reason": "new password file"})
        return False
    return True


def start(db: Database, settings: Settings, user_id: int | None, name: str) -> dict:
    """A new secret; it is not asked for until confirm() saw a code made with it."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    db.execute("INSERT OR REPLACE INTO second_factors (account,secret,enabled,last_step,failures,locked_until,file) "
               "VALUES (?,?,0,0,0,0,?)", (account(user_id), secret, file_mark(settings) if user_id is None else ""))
    address = f"otpauth://totp/{quote(f'NixFence:{name}')}?{urlencode({'secret': secret, 'issuer': 'NixFence'})}"
    return {"secret": secret, "qr": segno.make(address, error="m", micro=False).svg_data_uri(scale=5, border=4, light="#fff")}


def confirm(db: Database, user_id: int | None, code: str) -> bool:
    if not check(db, user_id, code):
        return False
    db.execute("UPDATE second_factors SET enabled=1 WHERE account=?", (account(user_id),))
    return True


def check(db: Database, user_id: int | None, code: str) -> bool:
    now = int(time.time())
    with db.connect() as live:
        live.execute("BEGIN IMMEDIATE")  # parallel requests must not share a try or a code
        row = live.execute("SELECT * FROM second_factors WHERE account=?", (account(user_id),)).fetchone()
        if not row:
            return False
        if row["locked_until"] > now:
            raise Locked("Too many wrong codes; try later")
        # One step before and after: clocks are never exactly equal.
        for step in range(now // _STEP - 1, now // _STEP + 2):
            if step > row["last_step"] and hmac.compare_digest(code_at(row["secret"], step), code):
                live.execute("UPDATE second_factors SET last_step=?,failures=0,locked_until=0 WHERE account=?",
                             (step, row["account"]))
                return True
        failures = row["failures"] + 1
        locked = failures >= _TRIES
        live.execute("UPDATE second_factors SET failures=?,locked_until=? WHERE account=?",
                     (0 if locked else failures, now + _LOCK if locked else 0, row["account"]))
    if locked:
        db.audit("second_factor_locked", detail={"user_id": user_id})
    return False


def remove(db: Database, user_id: int | None) -> None:
    db.execute("DELETE FROM second_factors WHERE account=?", (account(user_id),))
