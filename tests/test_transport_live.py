"""以本機 HTTP 伺服器實際走一次 urllib：登入、表單、JSON 主體、錯誤轉換、唯讀保護。"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from splunk_migration.client import ReadOnlyViolation, SplunkClient, SplunkError


class FakeSplunk(BaseHTTPRequestHandler):
    seen: ClassVar[list] = []

    def log_message(self, *args):
        pass

    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _record(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        FakeSplunk.seen.append((self.command, self.path, dict(self.headers), body))
        return body

    def do_GET(self):
        self._record()
        path = urlsplit(self.path).path
        if self.headers.get("Authorization") != "Splunk live-key":
            return self._send(401, {"messages": [{"type": "ERROR", "text": "Unauthorized"}]})
        if path == "/services/server/info":
            return self._send(200, {"entry": [{"content": {"version": "10.6.2.5", "serverName": "live"}}]})
        if path == "/services/authentication/users":
            return self._send(200, {"entry": [{"name": "alice"}]})
        return self._send(404, {"messages": [{"type": "ERROR", "text": "Not Found"}]})

    def do_POST(self):
        body = self._record()
        path = urlsplit(self.path).path
        if path == "/services/auth/login":
            form = parse_qs(body.decode())
            if form.get("password") == ["pw"]:
                return self._send(200, {"sessionKey": "live-key"})
            return self._send(401, {"messages": [{"type": "WARN", "text": "Login failed"}]})
        return self._send(201, {"ok": True})

    def do_DELETE(self):
        self._record()
        self._send(200, {})


@pytest.fixture
def server():
    FakeSplunk.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeSplunk)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_real_round_trip(server):
    c = SplunkClient(server, "admin", "pw", timeout=5)
    c.login()
    assert c.version == "10.6.2.5"
    assert [e["name"] for e in c.list_entries("/services/authentication/users")] == ["alice"]

    c.post("/services/authentication/users", {"name": "bob", "roles": ["user", "power"], "force_change_pass": True})
    method, _path, headers, body = FakeSplunk.seen[-1]
    assert method == "POST" and headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert parse_qs(body.decode())["roles"] == ["user", "power"]

    c.post_json("/servicesNS/nobody/search/storage/collections/data/a/batch_save", [{"_key": "1"}])
    assert json.loads(FakeSplunk.seen[-1][3]) == [{"_key": "1"}]

    c.delete("/servicesNS/nobody/search/storage/collections/data/a")
    assert FakeSplunk.seen[-1][0] == "DELETE"

    with pytest.raises(SplunkError) as ei:
        c.get_json("/services/nope")
    assert ei.value.status == 404 and "Not Found" in ei.value.message
    assert c.exists("/services/nope") is False


def test_wrong_password_reports_error(server):
    c = SplunkClient(server, "admin", "wrong", timeout=5)
    with pytest.raises(SplunkError) as ei:
        c.login()
    assert ei.value.status == 401 and "Login failed" in ei.value.message


def test_read_only_never_reaches_server(server):
    c = SplunkClient(server, "admin", "pw", timeout=5, read_only=True)
    c.login()
    before = len(FakeSplunk.seen)
    with pytest.raises(ReadOnlyViolation):
        c.post("/servicesNS/nobody/search/configs/conf-macros", {"name": "x"})
    assert len(FakeSplunk.seen) == before
