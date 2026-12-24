"""NixFence Community: authenticated host inventory and safe limited operations."""
from __future__ import annotations

import csv
import json
import hashlib
import io
import secrets
import sqlite3
import tempfile
import time
from contextlib import asynccontextmanager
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

from . import __version__, approvals, drift, monitor, rollout, second_factor
from .backup import BackupError, restore_backup, write_backup
from .config import Settings
from .database import ACTOR, SYSTEM, Database
from .engine import analyze_policy
from .passwords import ROLES, authenticate, built_in, new_hash, set_password
from .models import FirewallPolicy, PolicyAnalysis
from .plan import preview
from .remote import (ChangeError, RemoteError, call, confirm_change, expire_operations,
                     inspect, revert_change, stage_change, verify_change)
from .ssh import Host, SSH


MAX_BACKUP_BYTES = 256 * 1024 * 1024


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)
    code: str | None = Field(default=None, pattern=r"^[0-9]{6}$")


class CurrentPassword(Strict):
    password: str = Field(min_length=1, max_length=1024)


class Code(Strict):
    code: str = Field(pattern=r"^[0-9]{6}$")


class PasswordAndCode(CurrentPassword, Code):
    pass


class TokenCreate(Strict):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class PasswordChange(Strict):
    current: str = Field(min_length=1, max_length=1024)
    new: str = Field(min_length=15, max_length=1024)


class UserCreate(Strict):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$")
    role: Literal["viewer", "operator", "administrator"]
    password: str = Field(min_length=15, max_length=1024)


class UserChange(Strict):
    role: Literal["viewer", "operator", "administrator"] | None = None
    password: str | None = Field(default=None, min_length=15, max_length=1024)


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


class GroupData(Strict):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    host_ids: list[int] = Field(max_length=1000)


class SettingsChange(Strict):
    require_approval: bool


class MonitoringChange(Strict):
    minutes: Literal[0, 15, 60, 360, 1440]
    webhook: str | None = Field(default=None, max_length=2048)


class PolicyPreview(Strict):
    zone: str = Field(min_length=1, max_length=63)
    policy: FirewallPolicy


class RolloutCreate(Strict):
    group_id: int
    first_host_id: int
    change: FirewallChange | ServiceChange | SELinuxChange


def _operation(data: FirewallChange | ServiceChange | SELinuxChange) -> dict:
    """The arguments of stage_change for a requested change."""
    if isinstance(data, SELinuxChange):
        return {"kind": "selinux_boolean", "target": {"name": data.name}, "desired": data.enabled,
                "seconds": data.rollback_seconds}
    target: dict = {"zone": data.zone}
    if isinstance(data, ServiceChange):
        kind = "firewall_service"
        target["service"] = data.service
    else:
        kind = "firewall_port" if data.source is None else "firewall_source_port"
        target.update(port=data.port, protocol=data.protocol)
        if data.port_end is not None:
            target["port_end"] = data.port_end
        if data.source is not None:
            target["source"] = data.source
    return {"kind": kind, "target": target, "desired": data.allow, "seconds": data.rollback_seconds}


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_app(settings: Settings | None = None, db: Database | None = None,
               ssh_factory=None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate()
    db = db or Database(settings.database)
    ssh_factory = ssh_factory or (lambda h: SSH(settings, h))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        watcher = monitor.Monitor(db, ssh_factory)
        watcher.start()
        yield
        await run_in_threadpool(watcher.stop)

    app = FastAPI(title="NixFence Community", version=__version__, docs_url=None, redoc_url=None, lifespan=lifespan)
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

    def find_token(value: str) -> dict:
        """API tokens may read what a viewer may read, and nothing else."""
        scheme, _, token = value.partition(" ")
        row = db.one("SELECT id,name,used_at FROM api_tokens WHERE token_hash=?", (_hash(token.strip()),)) \
            if scheme.lower() == "bearer" and len(token) <= 256 else None
        if not row:
            raise HTTPException(401, "Invalid API token")
        now = int(time.time())
        if (row["used_at"] or 0) < now - 60:
            db.execute("UPDATE api_tokens SET used_at=? WHERE id=?", (now, row["id"]))
        return {"name": f"token {row['name']}", "role": "viewer", "user_id": None, "token_hash": None,
                "csrf_token": None, "expires_at": None}

    def find_session(request: Request) -> dict:
        if "authorization" in request.headers:
            return find_token(request.headers["authorization"])
        token = request.cookies.get("nixfence_session", "")
        if not token or len(token) > 256:
            raise HTTPException(401, "Authentication required")
        # The role is read on every request, so a change applies to open sessions at once.
        row = db.one("SELECT token_hash,csrf_token,expires_at,user_id,name,role FROM sessions "
                     "LEFT JOIN users ON users.id=user_id WHERE token_hash=?", (_hash(token),))
        if not row or row["expires_at"] < time.time():
            raise HTTPException(401, "Session expired")
        if row["user_id"] is None:
            row.update(name=settings.admin_user, role=built_in(settings)["role"])
        return row

    async def session(request: Request) -> dict:
        # Not a plain function: a context variable set in a worker thread would not reach the endpoint.
        user = await run_in_threadpool(find_session, request)
        ACTOR.set(user["name"])
        return user

    async def write_session(request: Request, user: dict = Depends(session),
                      x_csrf_token: str | None = Header(default=None)) -> dict:
        if user["csrf_token"] is None:
            raise HTTPException(403, "API tokens can only read")
        if not x_csrf_token or not secrets.compare_digest(x_csrf_token, user["csrf_token"]):
            raise HTTPException(403, "Missing or invalid CSRF token")
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != settings.allowed_origin:
            raise HTTPException(403, "Origin not allowed")
        return user

    def allow(user: dict, role: str) -> dict:
        if ROLES.index(user["role"]) < ROLES.index(role):
            raise HTTPException(403, f"This needs the {role} role")
        return user

    async def operator(user: dict = Depends(write_session)) -> dict:
        return allow(user, "operator")

    async def administrator(user: dict = Depends(write_session)) -> dict:
        return allow(user, "administrator")

    async def administrator_read(user: dict = Depends(session)) -> dict:
        return allow(user, "administrator")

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

    def check_password(request: Request, username: str, password: str) -> dict:
        """Refuse wrong credentials, and lock the address out after repeated failures."""
        ip = request.client.host if request.client else "unknown"
        now = int(time.time())
        attempt = db.one("SELECT * FROM login_failures WHERE address=?", (ip,))
        if attempt and attempt["locked_until"] > now:
            raise HTTPException(429, "Too many login attempts; try later")
        user = authenticate(db, settings, username, password)
        if not user:
            # Signing in does not reset the count, or a user could go on guessing the password of another one.
            recent = attempt and attempt["locked_until"] == 0 and attempt["last_at"] > now - 900
            count = (attempt["attempts"] if recent else 0) + 1
            lock = now + 300 if count >= 5 else 0
            db.execute("INSERT OR REPLACE INTO login_failures (address, attempts, locked_until, last_at) "
                       "VALUES (?,?,?,?)", (ip, count, lock, now))
            raise HTTPException(401, "Invalid credentials")
        return user

    @app.post("/api/auth/login")
    def login(data: Login, request: Request, response: Response):
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != settings.allowed_origin:
            raise HTTPException(403, "Origin not allowed")
        now = int(time.time())
        user = check_password(request, data.username, data.password)
        ACTOR.set(user["name"])
        needs_code = second_factor.enabled(db, settings, user["id"])
        if needs_code:
            if data.code is None:
                raise HTTPException(428, "Enter the code from your authenticator app")
            check_code(user["id"], data.code, 401)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        expires = now + settings.session_hours * 3600
        db.execute("INSERT INTO sessions (token_hash,csrf_token,expires_at,user_id) VALUES (?,?,?,?)",
                   (_hash(token), csrf, expires, user["id"]))
        db.execute("DELETE FROM sessions WHERE expires_at<?", (now,))
        response.set_cookie("nixfence_session", token, max_age=settings.session_hours * 3600,
                            httponly=True, secure=settings.cookie_secure, samesite="strict", path="/")
        db.audit("login_success")
        return {"username": user["name"], "role": user["role"], "csrf": csrf, "expires_at": expires,
                "second_factor": needs_code}

    @app.get("/api/auth/session")
    def me(user: dict = Depends(session)):
        return {"username": user["name"], "role": user["role"], "csrf": user["csrf_token"],
                "expires_at": user["expires_at"],
                "second_factor": user["csrf_token"] is not None and second_factor.enabled(db, settings, user["user_id"])}

    def check_code(user_id: int | None, code: str, status: int) -> None:
        try:
            if not second_factor.check(db, user_id, code):
                raise HTTPException(status, "Wrong or already used code")
        except second_factor.Locked as exc:
            raise HTTPException(429, str(exc)) from exc

    def check_own_password(request: Request, user: dict, password: str) -> None:
        try:
            check_password(request, user["name"], password)
        except HTTPException as exc:
            # 401 would tell the panel that the session ended.
            raise HTTPException(429 if exc.status_code == 429 else 403,
                                "Current password is wrong" if exc.status_code == 401 else exc.detail) from exc

    def end_other_sessions(user: dict) -> None:
        db.execute("DELETE FROM sessions WHERE user_id IS ? AND token_hash<>?", (user["user_id"], user["token_hash"]))

    @app.post("/api/auth/second-factor")
    def start_second_factor(data: CurrentPassword, request: Request, user: dict = Depends(write_session)):
        check_own_password(request, user, data.password)
        if second_factor.enabled(db, settings, user["user_id"]):
            raise HTTPException(409, "Two-factor sign-in is already on")
        return second_factor.start(db, settings, user["user_id"], user["name"])

    @app.post("/api/auth/second-factor/confirm")
    def confirm_second_factor(data: Code, user: dict = Depends(write_session)):
        if second_factor.enabled(db, settings, user["user_id"]):
            raise HTTPException(409, "Two-factor sign-in is already on")
        try:
            if not second_factor.confirm(db, user["user_id"], data.code):
                raise HTTPException(403, "Wrong code; check the time on your phone and on this server")
        except second_factor.Locked as exc:
            raise HTTPException(429, str(exc)) from exc
        end_other_sessions(user)
        db.audit("second_factor_added")
        return {"status": "on"}

    @app.post("/api/auth/second-factor/remove")
    def remove_second_factor(data: PasswordAndCode, request: Request, user: dict = Depends(write_session)):
        check_own_password(request, user, data.password)
        if second_factor.enabled(db, settings, user["user_id"]):
            check_code(user["user_id"], data.code, 403)
            second_factor.remove(db, user["user_id"])
            db.audit("second_factor_removed", detail={"name": user["name"]})
        return {"status": "off"}

    @app.post("/api/auth/password")
    def change_password(data: PasswordChange, request: Request, user: dict = Depends(write_session)):
        check_own_password(request, user, data.current)
        set_password(db, settings, user["user_id"], data.new)
        end_other_sessions(user)
        db.audit("password_changed")
        return {"status": "changed"}

    @app.post("/api/auth/logout")
    def logout(response: Response, request: Request, _user: dict = Depends(write_session)):
        token = request.cookies.get("nixfence_session", "")
        db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))
        response.delete_cookie("nixfence_session", path="/")
        db.audit("logout")
        return {"status": "signed_out"}

    @app.get("/api/v1/users")
    def users(_user: dict = Depends(administrator_read)):
        rows = [{**built_in(settings), "created_at": None}, *db.rows("SELECT id,name,role,created_at FROM users ORDER BY name")]
        return {"items": [{**row, "second_factor": second_factor.enabled(db, settings, row["id"])} for row in rows]}

    @app.post("/api/v1/users", status_code=201)
    def add_user(data: UserCreate, _user: dict = Depends(administrator)):
        if data.name.lower() in (settings.admin_user.lower(), SYSTEM):
            raise HTTPException(409, "This name is reserved")
        try:
            ident = db.execute("INSERT INTO users (name,role,salt,hash,created_at) VALUES (?,?,?,?,?)",
                               (data.name, data.role, *new_hash(data.password), int(time.time())))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "The user name is taken") from exc
        db.audit("user_added", detail={"id": ident, "name": data.name, "role": data.role})
        return {"id": ident}

    def other_user(user_id: int, me: dict) -> dict:
        row = db.one("SELECT id,name,role FROM users WHERE id=?", (user_id,))
        if not row:
            raise HTTPException(404, "User not found")
        if user_id == me["user_id"]:
            raise HTTPException(409, "Another administrator has to change your account")
        return row

    @app.put("/api/v1/users/{user_id}")
    def change_user(user_id: int, data: UserChange, me: dict = Depends(administrator)):
        row = other_user(user_id, me)
        if data.role:
            db.execute("UPDATE users SET role=? WHERE id=?", (data.role, user_id))
        if data.password:
            set_password(db, settings, user_id, data.password)
            db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        db.audit("user_changed", detail={"id": user_id, "name": row["name"], "role": data.role or row["role"],
                                         "password_reset": bool(data.password)})
        return {"status": "changed"}

    @app.delete("/api/v1/users/{user_id}")
    def remove_user(user_id: int, me: dict = Depends(administrator)):
        row = other_user(user_id, me)
        db.execute("DELETE FROM users WHERE id=?", (user_id,))  # with the sessions
        second_factor.remove(db, user_id)
        db.audit("user_removed", detail={"id": user_id, "name": row["name"]})
        return {"status": "removed"}

    @app.delete("/api/v1/users/{user_id}/second-factor")
    def remove_users_second_factor(user_id: int, me: dict = Depends(administrator)):
        row = other_user(user_id, me)
        second_factor.remove(db, user_id)
        db.audit("second_factor_removed", detail={"name": row["name"], "reason": "by an administrator"})
        return {"status": "off"}

    @app.get("/api/v1/tokens")
    def tokens(_user: dict = Depends(administrator_read)):
        return {"items": db.rows("SELECT id,name,created_at,used_at FROM api_tokens ORDER BY name")}

    @app.post("/api/v1/tokens", status_code=201)
    def add_token(data: TokenCreate, _user: dict = Depends(administrator)):
        token = "nxf_" + secrets.token_urlsafe(32)
        try:
            ident = db.execute("INSERT INTO api_tokens (name,token_hash,created_at) VALUES (?,?,?)",
                               (data.name, _hash(token), int(time.time())))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "The token name is taken") from exc
        db.audit("token_added", detail={"id": ident, "name": data.name})
        return {"id": ident, "token": token}

    @app.delete("/api/v1/tokens/{token_id}")
    def remove_token(token_id: int, _user: dict = Depends(administrator)):
        row = db.one("SELECT name FROM api_tokens WHERE id=?", (token_id,))
        if not row:
            raise HTTPException(404, "Token not found")
        db.execute("DELETE FROM api_tokens WHERE id=?", (token_id,))
        db.audit("token_removed", detail={"id": token_id, "name": row["name"]})
        return {"status": "removed"}

    @app.get("/api/v1/about")
    def about(_user: dict = Depends(session)):
        return {"product": "NixFence", "brand": "Byte2craft", "edition": "Community",
                "version": __version__, "host_support": "Rocky/Alma/RHEL 9 and 10",
                "capabilities": ["verified SSH discovery", "live firewalld port, service and source operations",
                                 "persistent SELinux boolean changes", "timed independent rollback",
                                 "audit trail", "detection of changes made outside NixFence", "offline policy analysis", "policy preview for a host"],
                "limitations": ["one open change per host",
                                "no cross-distribution production validation yet"]}

    @app.get("/api/v1/hosts")
    def hosts(_user: dict = Depends(session)):
        checks = {row.pop("host_id"): {**row, "detail": json.loads(row["detail"])}
                  for row in db.rows("SELECT host_id,checked_at,status,detail FROM host_checks")}
        return {"items": [{**row, "check": checks.get(row["id"])} for row in db.rows("SELECT * FROM hosts ORDER BY name")],
                "note": "Real hosts only; no synthetic inventory"}

    @app.post("/api/v1/hosts", status_code=201)
    def add_host(data: HostCreate, _user: dict = Depends(administrator)):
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
    def remove_host(host_id: int, force: bool = False, _user: dict = Depends(administrator)):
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
            out = drift.check(db, h, ssh_factory(h))
            if out["expected"]:
                lines = monitor.describe(out["changes"])
                monitor.record(db, host_id, "changed" if lines else "ok", lines)
            return out
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc
        except RemoteError as exc:
            monitor.record(db, host_id, "unreachable", [str(exc)[:300]])
            raise HTTPException(502, str(exc)) from exc

    @app.post("/api/v1/hosts/{host_id}/drift/accept")
    def accept_drift(host_id: int, data: AcceptState, _user: dict = Depends(operator)):
        h = load_host(host_id)
        try:
            out = drift.accept(db, h, ssh_factory(h), data.digest)
            monitor.record(db, host_id, "ok", [])
            return out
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

    def stage(host_id: int, operation: dict) -> dict:
        h = load_host(host_id)
        try:
            return stage_change(db, h, ssh_factory(h), **operation)
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc
        except (ValueError, RemoteError) as exc:
            raise HTTPException(502, str(exc)) from exc

    def stage_or_request(host_id: int, data, user: dict) -> dict:
        load_host(host_id)
        if approvals.required(db):
            return approvals.request(db, user, operation=_operation(data), host_id=host_id)
        return stage(host_id, _operation(data))

    @app.post("/api/v1/hosts/{host_id}/changes/firewall")
    def change_firewall(host_id: int, data: FirewallChange, user: dict = Depends(operator)):
        return stage_or_request(host_id, data, user)

    @app.post("/api/v1/hosts/{host_id}/changes/service")
    def change_service(host_id: int, data: ServiceChange, user: dict = Depends(operator)):
        return stage_or_request(host_id, data, user)

    @app.post("/api/v1/hosts/{host_id}/changes/selinux")
    def change_selinux(host_id: int, data: SELinuxChange, user: dict = Depends(operator)):
        return stage_or_request(host_id, data, user)

    def load_group(group_id: int) -> dict:
        group = db.one("SELECT * FROM host_groups WHERE id=?", (group_id,))
        if not group:
            raise HTTPException(404, "Group not found")
        return group

    def save_group(group_id: int | None, data: GroupData) -> dict:
        try:
            ident = db.save_group(group_id, data.name, data.host_ids)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "The group name is taken or a host does not exist") from exc
        db.audit("group_saved", detail={"id": ident, "name": data.name, "hosts": sorted(set(data.host_ids))})
        return {"id": ident}

    @app.get("/api/v1/groups")
    def groups(_user: dict = Depends(session)):
        return {"items": db.groups()}

    @app.post("/api/v1/groups", status_code=201)
    def add_group(data: GroupData, _user: dict = Depends(administrator)):
        return save_group(None, data)

    @app.put("/api/v1/groups/{group_id}")
    def change_group(group_id: int, data: GroupData, _user: dict = Depends(administrator)):
        load_group(group_id)
        return save_group(group_id, data)

    @app.delete("/api/v1/groups/{group_id}")
    def remove_group(group_id: int, _user: dict = Depends(administrator)):
        group = load_group(group_id)
        db.execute("DELETE FROM host_groups WHERE id=?", (group_id,))
        db.audit("group_removed", detail={"id": group_id, "name": group["name"]})
        return {"status": "removed"}

    def connect(host_id: int) -> tuple[Host, SSH]:
        h = load_host(host_id)
        return h, ssh_factory(h)

    def refusing(action, *args, **kwargs):
        try:
            return action(db, *args, **kwargs)
        except ChangeError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/api/v1/rollouts")
    def rollouts(_user: dict = Depends(session)):
        expire_operations(db)
        ACTOR.set(SYSTEM)  # looking at a rollout may record that it ended
        rows = db.rows("SELECT id FROM rollouts ORDER BY id DESC LIMIT 20")
        return {"items": [rollout.view(db, row["id"]) for row in rows]}

    @app.post("/api/v1/rollouts", status_code=201)
    def start_rollout(data: RolloutCreate, user: dict = Depends(operator)):
        group = load_group(data.group_id)
        if approvals.required(db):
            return refusing(approvals.request, user, operation=_operation(data.change),
                            host_id=data.first_host_id, group_id=data.group_id)
        return refusing(rollout.start, connect, group=group, canary=data.first_host_id, **_operation(data.change))

    @app.post("/api/v1/rollouts/{rollout_id}/next")
    def advance_rollout(rollout_id: int, _user: dict = Depends(operator)):
        return refusing(rollout.advance, connect, rollout_id)

    @app.post("/api/v1/rollouts/{rollout_id}/cancel")
    def cancel_rollout(rollout_id: int, _user: dict = Depends(operator)):
        return refusing(rollout.cancel, rollout_id)

    @app.get("/api/v1/settings")
    def get_settings(_user: dict = Depends(session)):
        return {"require_approval": approvals.required(db)}

    @app.put("/api/v1/settings")
    def change_settings(data: SettingsChange, _user: dict = Depends(administrator)):
        refusing(approvals.require, data.require_approval)
        return {"require_approval": approvals.required(db)}

    @app.get("/api/v1/monitoring")
    def monitoring(_user: dict = Depends(session)):
        return monitor.view(db)

    @app.put("/api/v1/monitoring")
    def change_monitoring(data: MonitoringChange, _user: dict = Depends(administrator)):
        refusing(monitor.configure, data.minutes, data.webhook)
        return monitor.view(db)

    @app.post("/api/v1/monitoring/test")
    def test_webhook(_user: dict = Depends(administrator)):
        if not monitor.view(db)["webhook_host"]:
            raise HTTPException(409, "Save a webhook first")
        if not monitor.send(db, "NixFence\nThis is a test message."):
            raise HTTPException(502, monitor.view(db)["webhook_error"])
        return {"status": "sent"}

    @app.get("/api/v1/requests")
    def requests(user: dict = Depends(session)):
        return {"items": approvals.listing(db, user)}

    @app.post("/api/v1/requests/{request_id}/approve")
    def approve_request(request_id: int, user: dict = Depends(operator)):
        row = refusing(approvals.approve, user, request_id)
        try:
            if row["group_id"] is None:
                return stage(row["host_id"], row["operation"])
            return refusing(rollout.start, connect, group=load_group(row["group_id"]), canary=row["host_id"],
                            **row["operation"])
        except HTTPException as exc:
            approvals.failed(db, request_id, str(exc.detail))
            raise

    @app.post("/api/v1/requests/{request_id}/reject")
    def reject_request(request_id: int, user: dict = Depends(operator)):
        refusing(approvals.reject, user, request_id)
        return {"status": "closed"}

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
    def confirm(operation_id: str, _user: dict = Depends(operator)):
        return on_operation(confirm_change, operation_id)

    @app.post("/api/v1/operations/{operation_id}/revert")
    def revert(operation_id: str, _user: dict = Depends(operator)):
        return on_operation(revert_change, operation_id)

    @app.post("/api/v1/operations/{operation_id}/verify")
    def verify(operation_id: str, _user: dict = Depends(operator)):
        return on_operation(verify_change, operation_id)

    @app.get("/api/v1/audit")
    def audit(_user: dict = Depends(session)):
        return {"items": db.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 150")}

    @app.post("/api/v1/hosts/{host_id}/policy/preview")
    def preview_policy(host_id: int, data: PolicyPreview, _user: dict = Depends(write_session)):
        h = load_host(host_id)
        if db.unresolved(host_id):
            raise HTTPException(409, "Confirm or revert the open change on this host first")
        try:
            return preview(data.policy, drift.read_state(ssh_factory(h)), data.zone, h.ssh_port)
        except ValueError as exc:  # includes ChangeError
            raise HTTPException(409, str(exc)) from exc
        except RemoteError as exc:
            raise HTTPException(502, str(exc)) from exc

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
    def backup(_user: dict = Depends(administrator_read)):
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
    async def restore(request: Request, _user: dict = Depends(administrator)):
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
