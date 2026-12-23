"""Runs inside the container of the old release (fill), then of the new one (verify)."""
import http.cookiejar
import json
import pathlib
import sqlite3
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"
DATABASE = "/data/nixfence.sqlite3"
BACKUP = pathlib.Path("/data/old-backup.sqlite3")
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
csrf = ""


def request(path, method="GET", data=None):
    body = data if data is None or isinstance(data, bytes) else json.dumps(data).encode()
    headers = {"Origin": BASE, "Content-Type": "application/json", "X-CSRF-Token": csrf}
    return opener.open(urllib.request.Request(BASE + path, method=method, data=body, headers=headers)).read()


def expect(condition, what):
    print("ok   " if condition else "FAIL ", what)
    if not condition:
        sys.exit(1)


def names(path):
    return [item["name"] for item in json.loads(request(path))["items"]]


for _ in range(60):
    try:
        request("/healthz")
        break
    except OSError:
        time.sleep(0.5)
with open("/run/nixfence-secrets/admin_password", encoding="utf-8") as handle:
    csrf = json.loads(request("/api/auth/login", "POST", {"username": "admin", "password": handle.read()}))["csrf"]

if sys.argv[1] == "fill":
    db = sqlite3.connect(DATABASE)
    db.execute("INSERT INTO hosts (name,address,ssh_port,ssh_user,created_at) VALUES ('old','192.0.2.1',22,'nixfence',1)")
    db.execute("INSERT INTO operations (id,host_id,kind,target,desired,before_runtime,status,expires_at,created_at) "
               """VALUES ('a',1,'firewall_port','{"port": 80, "protocol": "tcp", "zone": "public"}','on',0,"""
               "'confirmed',1,1)")
    db.commit()
    db.close()
    for path, method, data in (("/api/v1/groups", "POST", {"name": "web", "host_ids": [1]}), ("/api/v1/backup", "GET", None)):
        try:
            reply = request(path, method, data)
        except urllib.error.HTTPError as exc:  # releases before 0.5 have no groups, before 0.4 no backups
            if exc.code not in (404, 405):
                raise
            continue
        if method == "GET":
            BACKUP.write_bytes(reply)
    print("ok    filled", json.loads(request("/healthz"))["version"])
else:
    groups = sqlite3.connect(f"file:{DATABASE}?mode=ro", uri=True).execute("SELECT count(*) FROM host_groups").fetchone()[0]

    def check_data(when):
        expect(names("/api/v1/hosts") == ["old"], f"{when}: host")
        operations = json.loads(request("/api/v1/operations"))["items"]
        expect([(item["id"], item["status"]) for item in operations] == [("a", "confirmed")], f"{when}: change")
        expect(names("/api/v1/groups") == ["web"] * groups, f"{when}: {groups} groups")
        expect(json.loads(request("/api/v1/audit"))["items"], f"{when}: audit trail")

    check_data("after the upgrade")
    if BACKUP.exists():
        request("/api/v1/restore", "POST", BACKUP.read_bytes())
        check_data("after restoring the old backup")
