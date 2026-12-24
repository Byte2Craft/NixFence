"""Check hosts on a schedule and report what changed to a webhook.

A check only reads from a host. A bad result counts when a second look shortly afterwards
agrees, so a short network problem or a change that is just being confirmed raises no alarm.
A report is sent once per new situation, and again until the webhook has accepted it.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from . import drift
from .database import Database
from .remote import ChangeError, expire_operations
from .ssh import SSH, Host, RemoteError

INTERVALS = (0, 15, 60, 360, 1440)  # minutes; 0 is off
_CONFIG, _LAST_RUN, _ERROR = "monitoring", "monitoring_last_run", "monitoring_error"
_SECOND_LOOK = 30  # seconds
_LINES = 10  # differences per host in one message
_AUDIT = {"changed": "host_changed_outside", "unreachable": "host_check_failed", "ok": "host_as_expected"}
log = logging.getLogger("nixfence.monitor")


def _get(db: Database, key: str) -> str:
    row = db.one("SELECT value FROM settings WHERE key=?", (key,))
    return row["value"] if row else ""


def _set(db: Database, key: str, value: str) -> None:
    db.execute("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)", (key, value))


def _config(db: Database) -> dict:
    return {"minutes": 0, "webhook": "", **json.loads(_get(db, _CONFIG) or "{}")}


def view(db: Database) -> dict:
    """The configuration without the webhook address, which often is a secret itself."""
    config = _config(db)
    return {"minutes": config["minutes"], "webhook_host": urlsplit(config["webhook"]).hostname or "",
            "last_run": int(_get(db, _LAST_RUN) or 0), "webhook_error": _get(db, _ERROR)}


def configure(db: Database, minutes: int, webhook: str | None) -> None:
    """webhook: None keeps the current one, an empty text removes it."""
    config = _config(db)
    config["minutes"] = minutes
    if webhook is not None:
        if webhook:
            parts = urlsplit(webhook)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or not webhook.isascii() \
                    or any(char.isspace() for char in webhook):
                raise ChangeError("The webhook must be an http or https address without a user name")
        config["webhook"] = webhook
        _set(db, _ERROR, "")
    _set(db, _CONFIG, json.dumps(config))
    db.audit("monitoring_changed", detail={"minutes": minutes, "webhook_host": view(db)["webhook_host"]})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the administrator chose this address and no other


def send(db: Database, text: str) -> bool:
    """Post a message in the format Slack and Mattermost use. The answer is not kept."""
    webhook = _config(db)["webhook"]
    # Slack reads <...> as links and mentions; host settings must not be able to use that.
    body = json.dumps({"text": text.replace("<", "(").replace(">", ")")}).encode("utf-8")
    try:
        request = urllib.request.Request(webhook, data=body, headers={"Content-Type": "application/json",
                                                                      "User-Agent": "NixFence"})
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=10):
            pass
    except urllib.error.HTTPError as exc:
        _set(db, _ERROR, f"The webhook answered with HTTP {exc.code}")
        return False
    except (OSError, ValueError) as exc:
        # Never the exception text of a bad address: it can contain the address.
        _set(db, _ERROR, f"The webhook could not be reached ({type(exc).__name__})")
        return False
    _set(db, _ERROR, "")
    return True


def describe(changes: list[dict]) -> list[str]:
    return [f"{change['item']} {sign}{entry}" for change in changes
            for sign, key in (("+", "added"), ("-", "removed")) for entry in change[key]]


def _look(db: Database, host: Host, ssh: SSH) -> tuple[str, list[str]] | None:
    """The status of one host with its differences or error; None if a change is open."""
    if db.unresolved(host.id):
        return None
    before = db.latest_snapshot(host.id)
    if not before:
        return None  # nothing was accepted as expected yet
    try:
        out = drift.check(db, host, ssh)
    except (ChangeError, RemoteError, OSError) as exc:
        status, lines = "unreachable", [str(exc)[:300]]
    else:
        lines = describe(out["changes"])
        status = "changed" if lines else "ok"
    after = db.latest_snapshot(host.id)
    if db.unresolved(host.id) or not after or after["id"] != before["id"]:
        return None
    return status, lines


def record(db: Database, host_id: int, status: str, lines: list[str]) -> bool:
    """Store the latest result, and add it to the audit trail when it is news. Returns whether it was."""
    old = db.one("SELECT status FROM host_checks WHERE host_id=?", (host_id,))
    if not db.one("SELECT 1 FROM hosts WHERE id=?", (host_id,)):
        return False  # removed meanwhile
    db.execute("INSERT INTO host_checks (host_id,checked_at,status,detail) VALUES (?,?,?,?) ON CONFLICT(host_id) "
               "DO UPDATE SET checked_at=excluded.checked_at, status=excluded.status, detail=excluded.detail",
               (host_id, int(time.time()), status, json.dumps(lines[:100])))
    news = status != (old["status"] if old else "ok")
    if news:
        db.audit(_AUDIT[status], host_id=host_id, detail={"found": lines[:_LINES]})
    return news


def run(db: Database, ssh_factory: Callable[[Host], SSH], wait: Callable[[float], object]) -> None:
    """Check every host once and report new situations."""
    hosts = [Host(row["id"], row["name"], row["address"], row["ssh_port"], row["ssh_user"])
             for row in db.rows("SELECT * FROM hosts ORDER BY name")]
    results: dict[int, tuple[str, list[str]] | None] = {}

    def look(host: Host) -> None:
        try:
            results[host.id] = _look(db, host, ssh_factory(host))
        except Exception:  # one odd host must not keep the others from being checked
            log.exception("Checking host %s failed", host.id)
            results[host.id] = None

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(look, hosts))
        doubtful = [host for host in hosts if results[host.id] and results[host.id][0] != "ok"]
        if doubtful and wait(_SECOND_LOOK):
            return  # NixFence is stopping
        list(pool.map(look, doubtful))
    for host in hosts:
        result = results[host.id]
        if result:
            record(db, host.id, *result)
    _report(db)


def _report(db: Database) -> None:
    messages, reported = [], []
    for row in db.rows("SELECT host_checks.*, name FROM host_checks JOIN hosts ON hosts.id=host_id ORDER BY name"):
        lines = json.loads(row["detail"])
        # An error text can differ every time; the situation is still the same.
        situation = row["status"] if row["status"] != "changed" else \
            "changed " + hashlib.sha256(row["detail"].encode("utf-8")).hexdigest()
        if situation == (row["reported"] or "ok"):
            continue
        reported.append((situation, row["host_id"]))
        if row["status"] == "ok":
            messages.append(f"{row['name']}: as expected again")
            continue
        title = "changed outside NixFence" if row["status"] == "changed" else "could not be checked"
        more = [f"... and {len(lines) - _LINES} more"] if len(lines) > _LINES else []
        messages.append("\n".join([f"{row['name']}: {title}", *(f"  {line}" for line in lines[:_LINES] + more)]))
    if messages and _config(db)["webhook"] and send(db, "NixFence\n" + "\n".join(messages)):
        with db.connect() as live:
            live.executemany("UPDATE host_checks SET reported=? WHERE host_id=?", reported)


def report_operations(db: Database) -> bool:
    """Tell about changes that were not confirmed in time or whose outcome is unknown. False if that failed."""
    if not _config(db)["webhook"]:
        return True
    expire_operations(db)
    rows = db.rows("SELECT operations.id,kind,target,desired,detail,name FROM operations "
                   "JOIN hosts ON hosts.id=host_id WHERE operations.status='needs_review' "
                   "AND operations.id NOT IN (SELECT operation_id FROM reported_operations) ORDER BY operations.created_at")
    lines = []
    for row in rows:
        target = " ".join(str(value) for _key, value in sorted(json.loads(row["target"]).items()))
        lines.append(f"{row['name']}: a change needs a look in the panel\n"
                     f"  {row['kind']} {target} {row['desired']}\n  {row['detail'][:300]}")
    if not lines:
        return True
    if not send(db, "NixFence\n" + "\n".join(lines)):
        return False
    with db.connect() as live:
        live.executemany("INSERT OR IGNORE INTO reported_operations SELECT id FROM operations WHERE id=?",
                         [(row["id"],) for row in rows])
    return True


class Monitor:
    """Runs the checks in a thread of the control plane."""
    def __init__(self, db: Database, ssh_factory: Callable[[Host], SSH]):
        self._db, self._ssh_factory = db, ssh_factory
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="nixfence-monitor", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def due(self) -> bool:
        minutes = _config(self._db)["minutes"]
        return bool(minutes) and time.time() >= int(_get(self._db, _LAST_RUN) or 0) + minutes * 60

    def _loop(self) -> None:
        retry_at = 0.0
        while not self._stop.wait(20):
            try:
                if time.monotonic() >= retry_at and not report_operations(self._db):
                    retry_at = time.monotonic() + 300
                if self.due():
                    _set(self._db, _LAST_RUN, str(int(time.time())))
                    run(self._db, self._ssh_factory, self._stop.wait)
            except Exception:  # the next round may work again
                log.exception("The scheduled check failed")
