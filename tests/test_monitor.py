import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from nixfence import monitor
from nixfence.ssh import RemoteError


@pytest.fixture
def hook():
    """A webhook receiver: what arrived, and the status it answers with."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            server.seen.append(json.loads(body)["text"])
            self.send_response(server.code)
            if server.code == 302:
                self.send_header("Location", f"http://127.0.0.1:{server.server_port}/elsewhere")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen, server.code = [], 200
    server.url = f"http://127.0.0.1:{server.server_port}/secret-path"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def watched(enrolled, hook):
    client, db, fake, headers, host_id = enrolled
    client.headers.update(headers)
    out = client.put("/api/v1/monitoring", json={"minutes": 60, "webhook": hook.url})
    assert out.status_code == 200, out.text

    def run(between=lambda: None):
        monitor.run(db, lambda host: fake, lambda seconds: between())
        return client.get("/api/v1/hosts").json()["items"][0]["check"]
    return client, db, fake, host_id, run


def test_reports_each_situation_once(watched, hook):
    client, db, fake, host_id, run = watched
    assert run()["status"] == "ok" and hook.seen == []
    fake.rules["service"][False].add("ftp")
    check = run()
    assert (check["status"], check["detail"]) == ("changed", ["runtime/public/services +ftp"])
    run()
    assert len(hook.seen) == 1 and "rocky-01: changed outside NixFence\n  runtime/public/services +ftp" in hook.seen[0]
    fake.rules["service"][True].add("ftp")
    run()
    assert len(hook.seen) == 2  # something else changed as well
    digest = client.get(f"/api/v1/hosts/{host_id}/drift").json()["digest"]
    assert client.post(f"/api/v1/hosts/{host_id}/drift/accept", json={"digest": digest}).status_code == 200
    assert client.get("/api/v1/hosts").json()["items"][0]["check"]["status"] == "ok"
    run()
    assert len(hook.seen) == 3 and "as expected again" in hook.seen[2]
    rows = db.rows("SELECT actor,action FROM audit WHERE action LIKE 'host_ch%'")
    assert rows == [{"actor": "system", "action": "host_changed_outside"}]


def test_a_look_in_the_panel_counts_too(watched, hook):
    client, db, fake, host_id, run = watched

    def status():
        return client.get("/api/v1/hosts").json()["items"][0]["check"]["status"]
    fake.rules["service"][False].add("ftp")
    for _ in range(2):
        assert client.get(f"/api/v1/hosts/{host_id}/drift").status_code == 200
    assert status() == "changed" and hook.seen == []
    assert [row["actor"] for row in db.rows("SELECT actor FROM audit WHERE action='host_changed_outside'")] == ["admin"]
    run()
    assert len(hook.seen) == 1  # the message still goes out with the next scheduled check
    fake.drop_reply = True
    assert client.get(f"/api/v1/hosts/{host_id}/drift").status_code == 502
    assert status() == "unreachable"


def test_unreachable_host_and_short_problems(watched, hook):
    _client, _db, fake, _host_id, run = watched
    def back():
        fake.drop_reply = False
    fake.drop_reply = True
    assert run(between=back)["status"] == "ok" and hook.seen == []
    fake.drop_reply = True
    assert run()["status"] == "unreachable" and "could not be checked" in hook.seen[0]
    back()
    assert run()["status"] == "ok" and len(hook.seen) == 2


def test_open_change_is_not_reported(watched, hook):
    client, _db, fake, host_id, run = watched
    run()
    out = client.post(f"/api/v1/hosts/{host_id}/changes/service",
                      json={"zone": "public", "service": "https", "allow": True})
    fake.rules["service"][False].add("ftp")
    assert run()["status"] == "ok" and hook.seen == []
    assert client.post(f"/api/v1/operations/{out.json()['id']}/confirm").status_code == 200
    assert run()["detail"] == ["runtime/public/services +ftp"]


@pytest.mark.parametrize("code", [500, 302])
def test_message_is_sent_again_until_accepted(watched, hook, code):
    client, _db, fake, _host_id, run = watched
    fake.rules["service"][False].add("ftp")
    hook.code = code
    run()
    assert len(hook.seen) == 1  # a redirect is not followed
    assert client.get("/api/v1/monitoring").json()["webhook_error"] == f"The webhook answered with HTTP {code}"
    assert client.post("/api/v1/monitoring/test").status_code == 502
    hook.code = 200
    run()
    run()
    assert len(hook.seen) == 3 and client.get("/api/v1/monitoring").json()["webhook_error"] == ""


def test_unconfirmed_change_is_reported_once(watched, hook):
    client, db, _fake, host_id, _run = watched
    client.post(f"/api/v1/hosts/{host_id}/changes/service", json={"zone": "public", "service": "https", "allow": True})
    monitor.report_operations(db)
    assert hook.seen == []
    db.execute("UPDATE operations SET expires_at=1")
    hook.code = 500
    for _ in range(2):
        monitor.report_operations(db)
        hook.code = 200
    monitor.report_operations(db)
    assert len(hook.seen) == 2 and "firewall_service https public on" in hook.seen[1]


def test_webhook_address_stays_private(watched, hook):
    client, db, _fake, _host_id, _run = watched
    assert client.post("/api/v1/monitoring/test").status_code == 200
    assert client.put("/api/v1/monitoring", json={"minutes": 15}).json()["webhook_host"] == "127.0.0.1"
    shown = client.get("/api/v1/monitoring").text + str(db.rows("SELECT detail FROM audit"))
    assert "secret-path" not in shown and b"secret-path" not in client.get("/api/v1/backup").content
    assert client.put("/api/v1/monitoring", json={"minutes": 15, "webhook": ""}).json()["webhook_host"] == ""
    assert client.post("/api/v1/monitoring/test").status_code == 409


@pytest.mark.parametrize("url", ["ftp://example.org/x", "https://", "file:///etc/passwd", "https://a:b@example.org/",
                                 "https://example.org/a b"])
def test_bad_webhooks(watched, url):
    assert watched[0].put("/api/v1/monitoring", json={"minutes": 0, "webhook": url}).status_code == 409


def test_message_has_no_markup(watched, hook):
    monitor.send(watched[1], "rule <!channel>")
    assert hook.seen == ["rule (!channel)"]


def test_schedule(watched):
    _client, db, fake, _host_id, _run = watched
    watcher = monitor.Monitor(db, lambda host: fake)
    assert watcher.due()
    monitor._set(db, monitor._LAST_RUN, str(int(time.time()) - 59 * 60))
    assert not watcher.due()
    monitor._set(db, monitor._LAST_RUN, str(int(time.time()) - 61 * 60))
    assert watcher.due()
    monitor.configure(db, 0, None)
    assert not watcher.due()


def test_one_broken_host_does_not_stop_the_others(watched):
    client, db, fake, _host_id, _run = watched
    db.execute("INSERT INTO hosts (name,address,ssh_port,ssh_user,created_at) VALUES ('a','192.0.2.9',22,'x',1)")
    db.add_snapshot(db.one("SELECT id FROM hosts WHERE name='a'")["id"], "enrolled", {})

    def connect(host):
        if host.name == "a":
            raise KeyError("odd")
        return fake
    monitor.run(db, connect, lambda seconds: None)
    checks = {host["name"]: host["check"] for host in client.get("/api/v1/hosts").json()["items"]}
    assert checks["a"] is None and checks["rocky-01"]["status"] == "ok"


def test_thread_starts_and_stops(environment):
    client = environment[0]
    with client:
        assert "nixfence-monitor" in {thread.name for thread in threading.enumerate()}
    assert "nixfence-monitor" not in {thread.name for thread in threading.enumerate()}


def test_remote_error_is_the_reason_shown(watched):
    _client, db, _fake, _host_id, _run = watched

    class Down:
        def sudo(self, *args, **kwargs):
            raise RemoteError("No route to host")
    monitor.run(db, lambda host: Down(), lambda seconds: None)
    assert json.loads(db.one("SELECT detail FROM host_checks")["detail"]) == ["No route to host"]
