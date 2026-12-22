"""NixFence Community: authenticated host inventory and safe limited operations."""
from __future__ import annotations

import csv
import hashlib
import io
import secrets
import tempfile
import time
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, drift
from .backup import BackupError, restore_backup, write_backup
from .config import Settings
from .database import Database
from .engine import analyze_policy
from .passwords import password_matches, set_password
from .models import FirewallPolicy, PolicyAnalysis
from .remote import (ChangeError, RemoteError, call, confirm_change, expire_operations,
                     inspect, revert_change, stage_change, verify_change)
from .ssh import Host, SSH


MAX_BACKUP_BYTES = 256 * 1024 * 1024


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class PasswordChange(Strict):
    current: str = Field(min_length=1, max_length=1024)
    new: str = Field(min_length=15, max_length=1024)


class AcceptState(Strict):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class HostCreate(Strict):
    name: str = Field(min_length=1, max_length=64)
    address: str = Field(min_length=1, max_length=253)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_user: str = Field(min_length=1, max_length=32)


class FirewallChange(Strict):
    zone: str = Field(min_length=1, max_length=63)
    port: int = Field(ge=1, le=65535)
    port_end: int | None = Field(default=None, ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    source: str | None = Field(default=None, max_length=64)
    allow: bool
    rollback_seconds: int = Field(default=300, ge=120, le=900)

    @field_validator("source")
    @classmethod
    def normalize_source(cls, value: str | None) -> str | None:
        return None if value is None else str(ip_network(value.strip(), strict=False))


    @model_validator(mode="after")
    def check_range(self) -> FirewallChange:
        if self.port_end is not None and self.port_end <= self.port:
            raise ValueError("the last port of a range must be higher than the first")
        return self


class ServiceChange(Strict):
    zone: str = Field(min_length=1, max_length=63)
    service: str = Field(min_length=1, max_length=63)
    allow: bool
    rollback_seconds: int = Field(default=300, ge=120, le=900)


class SELinuxChange(Strict):
    name: str = Field(min_length=1, max_length=128)
    enabled: bool
    rollback_seconds: int = Field(default=300, ge=120, le=900)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_app(settings: Settings | None = None, db: Database | None = None,
               ssh_factory=None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate()
    db = db or Database(settings.database)
    ssh_factory = ssh_factory or (lambda h: SSH(settings, h))
    app = FastAPI(title="NixFence Community", version=__version__, docs_url=None, redoc_url=None)
    hostnames = ["127.0.0.1", "localhost"]
    configured_hostname = urlparse(settings.allowed_origin).hostname
    if configured_hostname:
        hostnames.append(configured_hostname)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hostnames)
    app.mount("/static", StaticFiles(directory=str(settings.web_dir)), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response.headers["Cache-Control"] = "no-store"
        return response

    def session(request: Request) -> dict:
        token = request.cookies.get("nixfence_session", "")
        if not token or len(token) > 256:
            raise HTTPException(401, "Authentication required")
        row = db.one("SELECT token_hash,csrf_token,expires_at FROM sessions WHERE token_hash=?", (_hash(token),))
        if not row or row["expires_at"] < time.time():
            raise HTTPException(401, "Session expired")
        return row

    def write_session(request: Request, user: dict = Depends(session),
                      x_csrf_token: str | None = Header(default=None)) -> dict:
        if not x_csrf_token or not secrets.compare_digest(x_csrf_token, user["csrf_token"]):
            raise HTTPException(403, "Missing or invalid CSRF token")
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != settings.allowed_origin:
            raise HTTPException(403, "Origin not allowed")
        return user

    def load_host(host_id: int) -> Host:
        row = db.one("SELECT * FROM hosts WHERE id=?", (host_id,))
        if not row:
            raise HTTPException(404, "Host not found")
        return Host(row["id"], row["name"], row["address"], row["ssh_port"], row["ssh_user"])

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(settings.web_dir / "index.html")

    @app.get("/healthz")
    def health():
        return {"status": "ok", "edition": "community", "version": __version__}

    def check_password(request: Request, password: str, username: str = settings.admin_user) -> None:
        """Refuse wrong credentials, and lock the address out after repeated failures."""
        ip = request.client.host if request.client else "unknown"
        now = int(time.time())
        attempt = db.one("SELECT attempts, locked_until FROM login_failures WHERE address=?", (ip,))
        if attempt and attempt["locked_until"] > now:
            raise HTTPException(429, "Too many login attempts; try later")
        good_user = secrets.compare_digest(username.encode(), settings.admin_user.encode())
        if not (password_matches(db, settings, password) and good_user):
            count = (attempt["attempts"] if attempt and attempt["locked_until"] == 0 else 0) + 1
            lock = now + 300 if count >= 5 else 0
            db.execute("INSERT OR REPLACE INTO login_failures (address, attempts, locked_until) VALUES (?,?,?)",
                       (ip, count, lock))
            raise HTTPException(401, "Invalid credentials")
        db.execute("DELETE FROM login_failures WHERE address=?", (ip,))

    @app.post("/api/auth/login")
    def login(data: Login, request: Request, response: Response):
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != settings.allowed_origin:
            raise HTTPException(403, "Origin not allowed")
        now = int(time.time())
        check_password(request, data.password, data.username)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        expires = now + settings.session_hours * 3600
        db.execute("INSERT INTO sessions (token_hash,csrf_token,expires_at) VALUES (?,?,?)",
                   (_hash(token), csrf, expires))
        db.execute("DELETE FROM sessions WHERE expires_at<?", (now,))
        response.set_cookie("nixfence_session", token, max_age=settings.session_hours * 3600,
                            httponly=True, secure=settings.cookie_secure, samesite="strict", path="/")
        db.audit("login_success")
        return {"username": settings.admin_user, "csrf": csrf, "expires_at": expires}

    @app.get("/api/auth/session")
    def me(user: dict = Depends(session)):
        return {"username": settings.admin_user, "csrf": user["csrf_token"],
                "expires_at": user["expires_at"]}

    @app.post("/api/auth/password")
    def change_password(data: PasswordChange, request: Request, user: dict = Depends(write_session)):
        try:
            check_password(request, data.current)
        except HTTPException as exc:
            # 401 would tell the panel that the session ended.
            raise HTTPException(429 if exc.status_code == 429 else 403,
                                "Current password is wrong" if exc.status_code == 401 else exc.detail) from exc
        set_password(db, settings, data.new)
        db.execute("DELETE FROM sessions WHERE token_hash<>?", (user["token_hash"],))
        db.audit("password_changed")
        return {"status": "changed"}

    @app.post("/api/auth/logout")
    def logout(response: Response, request: Request, _user: dict = Depends(write_session)):
        token = request.cookies.get("nixfence_session", "")
        db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))
        response.delete_cookie("nixfence_session", path="/")
        db.audit("logout")
        return {"status": "signed_out"}

    @app.get("/api/v1/about")
    def about(_user: dict = Depends(session)):
        return {"product": "NixFence", "brand": "Byte2craft", "edition": "Community",
                "version": __version__, "host_support": "Rocky/Alma/RHEL 9",
                "capabilities": ["verified SSH discovery", "live firewalld port, service and source operations",
                                 "persistent SELinux boolean changes", "timed independent rollback",
                                 "audit trail", "detection of changes made outside NixFence", "offline policy analysis"],
                "limitations": ["single-admin", "one change at a time",
                                "no cross-distribution production validation yet"]}

    @app.get("/api/v1/hosts")
    def hosts(_user: dict = Depends(session)):
        return {"items": db.rows("SELECT * FROM hosts ORDER BY name"),
                "note": "Real hosts only; no synthetic inventory"}

    @app.post("/api/v1/hosts", status_code=201)
    def add_host(data: HostCreate, _user: dict = Depends(write_session)):
        h = Host(None, data.name, data.address, data.ssh_port, data.ssh_user)
        try:
            h.validate()
            info = inspect(h, ssh_factory(h))  # fail closed; no unverified hosts in inventory
            state = drift.read_state(ssh_factory(h))
            ident = db.execute("INSERT INTO hosts (name,address,ssh_port,ssh_user,created_at) VALUES (?,?,?,?,?)",
                               (h.name, h.address, h.ssh_port, h.ssh_user, int(time.time())))
        except (ValueError, ChangeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        except RemoteError as exc:
            raise HTTPException(502, f"SSH discovery failed: {exc}") from exc
        except Exception as exc:
            if isinstance(exc, HTTPException):
                raise
            raise HTTPException(409, "Host already enrolled or database rejected the record") from exc
        db.add_snapshot(ident, "enrolled", state)
        db.audit("host_enrolled", host_id=ident, detail={"address": h.address, "os": info["os"]})
        return {"id": ident, "inspection": info}

    @app.delete("/api/v1/hosts/{host_id}")
    def remove_host(host_id: int, force: bool = False, _user: dict = Depends(write_session)):
        h = load_host(host_id)
        try:
            db.remove_host(host_id, force=force)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        db.audit("host_removed", host_id=host_id, detail={"name": h.name, "address": h.address, "force": force})
        return {"status": "removed"}

    @app.get("/api/v1/hosts/{host_id}/inspect")
    def inspect_host(host_id: int, _user: dict = Depends(session)):
        h = load_host(host_id)
        try:
            return inspect(h, ssh_factory(h))
        except (ChangeError, RemoteError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.get("/api/v1/hosts/{host_id}/selinux/booleans")
    def selinux_booleans(host_id: int, _user: dict = Depends(session)):
        h = load_host(host_id)
        try:
            items = call(ssh_factory(h), "booleans")["items"]
            return {"items": [{"name": name, "enabled": items[name]} for name in sorted(items)]}
        except (ChangeError, RemoteError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.get("/api/v1/hosts/{host_id}/firewall")
    def firewall(host_id: int, zone: str, _user: dict = Depends(session)):
        h = load_host(host_id)
        try:
            reply = call(ssh_factory(h), "zone", zone)
            return {key: reply[key] for key in ("zone", "ports", "services", "rich_rules")}
        except (ChangeError, RemoteError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.get("/api/v1/hosts/{host_id}/drift")
    def check_drift(host_id: int, _user: dict = Depends(session)):
        h = load_host(host_id)
        try:
            return drift.check(db, h, ssh_factory(h))
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc
        except RemoteError as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/api/v1/hosts/{host_id}/drift/accept")
    def accept_drift(host_id: int, data: AcceptState, _user: dict = Depends(write_session)):
        h = load_host(host_id)
        try:
            return drift.accept(db, h, ssh_factory(h), data.digest)
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc
        except RemoteError as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.get("/api/v1/hosts/{host_id}/snapshots")
    def snapshots(host_id: int, _user: dict = Depends(session)):
        load_host(host_id)
        return {"items": db.rows("SELECT id,created_at,reason FROM snapshots WHERE host_id=? ORDER BY id DESC",
                                 (host_id,))}

    @app.get("/api/v1/hosts/{host_id}/snapshots/compare")
    def compare_snapshots(host_id: int, old: int, new: int, _user: dict = Depends(session)):
        try:
            return {"changes": drift.compare_snapshots(db, host_id, old, new)}
        except ChangeError as exc:
            raise HTTPException(404, str(exc)) from exc

    def stage(host_id: int, kind: str, target: dict, desired: bool, seconds: int) -> dict:
        h = load_host(host_id)
        try:
            return stage_change(db, h, ssh_factory(h), kind=kind, target=target, desired=desired, seconds=seconds)
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc
        except (ValueError, RemoteError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/api/v1/hosts/{host_id}/changes/firewall")
    def change_firewall(host_id: int, data: FirewallChange, _user: dict = Depends(write_session)):
        target = {"zone": data.zone, "port": data.port, "protocol": data.protocol}
        if data.port_end is not None:
            target["port_end"] = data.port_end
        if data.source is None:
            return stage(host_id, "firewall_port", target, data.allow, data.rollback_seconds)
        return stage(host_id, "firewall_source_port", {**target, "source": data.source},
                     data.allow, data.rollback_seconds)

    @app.post("/api/v1/hosts/{host_id}/changes/service")
    def change_service(host_id: int, data: ServiceChange, _user: dict = Depends(write_session)):
        return stage(host_id, "firewall_service", {"zone": data.zone, "service": data.service},
                     data.allow, data.rollback_seconds)

    @app.post("/api/v1/hosts/{host_id}/changes/selinux")
    def change_selinux(host_id: int, data: SELinuxChange, _user: dict = Depends(write_session)):
        return stage(host_id, "selinux_boolean", {"name": data.name}, data.enabled, data.rollback_seconds)

    @app.get("/api/v1/operations")
    def operations(_user: dict = Depends(session)):
        expire_operations(db)
        return {"items": db.rows("SELECT * FROM operations ORDER BY created_at DESC LIMIT 100"),
                "warning": "Expired host timers must be inspected to verify actual rollback"}

    def on_operation(action, operation_id: str) -> dict:
        row = db.one("SELECT host_id FROM operations WHERE id=?", (operation_id,))
        if not row:
            raise HTTPException(404, "Operation not found")
        h = load_host(row["host_id"])
        try:
            return action(db, h, ssh_factory(h), operation_id)
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc
        except RemoteError as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/api/v1/operations/{operation_id}/confirm")
    def confirm(operation_id: str, _user: dict = Depends(write_session)):
        return on_operation(confirm_change, operation_id)

    @app.post("/api/v1/operations/{operation_id}/revert")
    def revert(operation_id: str, _user: dict = Depends(write_session)):
        return on_operation(revert_change, operation_id)

    @app.post("/api/v1/operations/{operation_id}/verify")
    def verify(operation_id: str, _user: dict = Depends(write_session)):
        return on_operation(verify_change, operation_id)

    @app.get("/api/v1/audit")
    def audit(_user: dict = Depends(session)):
        return {"items": db.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 150")}

    @app.get("/api/v1/audit/export")
    def export_audit(_user: dict = Depends(session)):
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["time_utc", "actor", "action", "host_id", "detail"])
        for row in db.rows("SELECT * FROM audit ORDER BY id"):
            when = datetime.fromtimestamp(row["created_at"], timezone.utc).isoformat()
            writer.writerow([when, row["actor"], row["action"], row["host_id"], row["detail"]])
        return Response(out.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="nixfence-audit.csv"'})

    def temporary_file() -> Path:
        # Next to the database: the container's /tmp is small and the rest is read-only.
        with tempfile.NamedTemporaryFile(dir=db.path.parent, suffix=".tmp", delete=False) as handle:
            return Path(handle.name)

    @app.get("/api/v1/backup")
    def backup(_user: dict = Depends(session)):
        path = temporary_file()
        try:
            write_backup(db, path)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        db.audit("backup_created")
        name = datetime.now(timezone.utc).strftime("nixfence-%Y%m%d-%H%M%S.sqlite3")
        return FileResponse(path, media_type="application/vnd.sqlite3", filename=name,
                            background=BackgroundTask(path.unlink, missing_ok=True))

    @app.post("/api/v1/restore")
    async def restore(request: Request, _user: dict = Depends(write_session)):
        path = temporary_file()
        try:
            size = 0
            with path.open("wb") as handle:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_BACKUP_BYTES:
                        raise HTTPException(413, "The backup file is too large")
                    handle.write(chunk)
            restored = await run_in_threadpool(restore_backup, db, path)
        except BackupError as exc:
            raise HTTPException(409, str(exc)) from exc
        finally:
            path.unlink(missing_ok=True)
        await run_in_threadpool(db.audit, "backup_restored", detail=restored)
        return {"status": "restored", **restored}

    @app.post("/api/v1/policies/analyze", response_model=PolicyAnalysis)
    def analyze(policy: FirewallPolicy, _user: dict = Depends(write_session)):
        return analyze_policy(policy)

    return app
