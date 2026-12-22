from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nixfence.api import create_app
from nixfence.config import Settings
from nixfence.database import Database
from nixfence.remote import HELPER
from nixfence.ssh import RemoteError, Result


def load_helper(state_dir):
    path = str(Path(__file__).resolve().parents[1] / "host" / "nixfence-helper")
    loader = importlib.machinery.SourceFileLoader("nixfence_helper", path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("nixfence_helper", loader))
    loader.exec_module(module)
    module.STATE_DIR = str(state_dir)
    module.lock = contextlib.nullcontext
    if os.name == "nt":  # directories cannot be opened there; the helper itself only runs on Linux
        module.save = lambda op: Path(module.record_path(op["id"])).write_text(json.dumps(op), encoding="utf-8")
    return module


def covers(rule, value):
    (ports, protocol), (wanted, other) = rule.split("/"), value.split("/")
    ends = [int(n) for n in ports.split("-")]
    return protocol == other and all(ends[0] <= int(n) <= ends[-1] for n in wanted.split("-"))


class FakeHost:
    """Runs the real host helper against simulated firewalld, SELinux and systemd."""
    def __init__(self, state_dir):
        state_dir.mkdir()
        self.helper = load_helper(state_dir)
        self.helper.run = self.command
        self.helper.cmd_inspect = self.inspect
        self.helper.COMMANDS["inspect"] = (self.inspect, 0)
        self.calls = []          # commands the helper ran on the host
        self.requests = []       # what arrived over SSH
        self.rules = {name: {False: set(), True: set()} for name in ("port", "service", "rich-rule")}  # by permanent
        self.rules["service"] = {False: {"ssh"}, True: {"ssh"}}
        self.booleans = {"httpd_can_network_connect": False, "nis_enabled": True}
        self.stored = dict(self.booleans)
        self.timers = set()
        self.fail = lambda args: False
        self.drop_reply = False
        self.firewalld = "running"
        self.os = {"id": "rocky", "version": "9.5", "name": "Rocky Linux 9.5"}

    @property
    def ports(self):
        return self.rules["port"]

    @ports.setter
    def ports(self, value):
        self.rules["port"] = value

    # SSH side
    def sudo(self, *args, expect=(0,), timeout=25):
        self.requests.append(args)
        assert args[0] == HELPER, "only the helper may run as root"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.helper.main(list(args[1:]))
        if self.drop_reply:
            raise RemoteError("SSH remote command timed out")
        assert code in expect
        return Result(code, out.getvalue().strip(), "")

    # Host side
    def inspect(self):
        return {"os": self.os, "firewalld": self.firewalld, "selinux": "Enforcing", "default_zone": "public",
                "zones": ["public", "home"], "services": ["https", "ssh"], "active_zones": "public", "zone_details": "", "helper_version": "test"}

    def command(self, *args, ok=(0,), timeout=20):
        self.calls.append(args)
        if self.fail(args):
            raise self.helper.Failed(f"{args[0]} failed")
        if args[0] == "firewall-cmd":
            action, _, value = args[-1].partition("=")
            if action == "--get-default-zone":
                return 0, "public"
            if action == "--list-all-zones":
                return 0, self.list_all_zones("--permanent" in args)
            if action == "--get-zones":
                return 0, "public home"
            if action == "--get-services":
                return 0, "https ssh"
            if action == "--info-service":
                return 0, f"{value}\n  ports: {'22/tcp' if value == 'ssh' else '443/tcp'}\n  protocols: "
            verb, _, name = action[2:].partition("-")
            if verb == "list":
                rules = self.rules[name[:-1]]["--permanent" in args]
                return 0, ("\n" if name == "rich-rules" else " ").join(sorted(rules))
            rules = self.rules[name]["--permanent" in args]
            if verb == "query":
                covered = value in rules or name == "port" and any(covers(rule, value) for rule in rules)
                return (0, "yes") if covered else (1, "no")
            getattr(rules, {"add": "add", "remove": "discard"}[verb])(value)
            return 0, "success"
        if args == ("getenforce",):
            return 0, "Enforcing"
        if args == ("getsebool", "-a"):
            return 0, "\n".join(f"{k} --> {'on' if v else 'off'}" for k, v in self.booleans.items())
        if args[0] == "setsebool":
            if args[1] == "-P":
                self.stored[args[2]] = args[3] == "on"
            self.booleans[args[-2]] = args[-1] == "on"
            return 0, ""
        if args == ("semanage", "boolean", "-l", "-n"):
            word = {True: "on", False: "off"}
            return 0, "\n".join(f"{k:<30} ({word[v]:<5},{word[self.stored[k]]:>5})  Allow {k}"
                                for k, v in self.booleans.items())
        if args == ("sshd", "-T"):
            return 0, "port 22\nport 2222\naddressfamily any"
        if args[0] == "systemd-run":
            self.timers.add(next(a for a in args if a.startswith("--unit=")).split("=")[1] + ".timer")
            return 0, ""
        if args[:2] == ("systemctl", "is-active"):
            return (0, "active") if args[2] in self.timers else (3, "inactive")
        if args[:2] == ("systemctl", "stop"):
            self.timers.discard(args[2])
            return 0, ""
        raise AssertionError(f"Unexpected host command {args}")

    def list_all_zones(self, permanent):
        ports, services, rich = (self.rules[name][permanent] for name in ("port", "service", "rich-rule"))
        active = "" if permanent else " (default, active)"
        return "\n".join([
            "home", "  target: default", "  services: ssh", "  ports: ", "  rich rules: ", "",
            "public" + active, "  target: default", "  interfaces: " + ("" if permanent else "eth0"),
            "  services: " + " ".join(services), "  ports: " + " ".join(ports), "  forward-ports: ",
            "\tport=80:proto=tcp:toport=8080:toaddr=", "  rich rules: ", *("\t" + rule for rule in rich)])

    def fire_timer(self, op_id):
        """What systemd does at the deadline."""
        self.timers.discard(f"nixfence-rb-{op_id}.timer")
        with contextlib.redirect_stdout(io.StringIO()):
            return self.helper.main(["rollback", op_id])


@pytest.fixture
def environment(tmp_path):
    secret = tmp_path / "secrets"
    secret.mkdir()
    (secret / "admin_password").write_text("not-a-default-password-value-123456", encoding="utf-8")
    (secret / "id_ed25519").write_text("fake-key-no-real-ssh", encoding="utf-8")
    (secret / "known_hosts").write_text("test.example.org ssh-ed25519 AAAA...", encoding="utf-8")
    web = Path(__file__).resolve().parents[1] / "web"
    settings = Settings(database=tmp_path / "data" / "db.sqlite3", admin_user="admin",
                        admin_password_file=secret / "admin_password", ssh_key=secret / "id_ed25519",
                        known_hosts=secret / "known_hosts", web_dir=web,
                        cookie_secure=False, allowed_origin="http://127.0.0.1:8080")
    db = Database(settings.database)
    fake = FakeHost(tmp_path / "host")
    client = TestClient(create_app(settings, db=db, ssh_factory=lambda h: fake),
                        base_url="http://127.0.0.1:8080")
    return client, db, fake, settings


@pytest.fixture
def authenticated(environment):
    client, db, fake, _settings = environment
    out = client.post("/api/auth/login", json={"username": "admin",
                      "password": "not-a-default-password-value-123456"})
    assert out.status_code == 200
    csrf = out.json()["csrf"]
    headers = {"X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:8080"}
    return client, db, fake, headers


@pytest.fixture
def enrolled(authenticated):
    client, db, fake, headers = authenticated
    res = client.post("/api/v1/hosts", json={"name": "rocky-01", "address": "192.0.2.12",
                       "ssh_user": "nixfence", "ssh_port": 22}, headers=headers)
    assert res.status_code == 201, res.text
    return client, db, fake, headers, res.json()["id"]
