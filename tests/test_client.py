import io
import ssl
import urllib.error
import urllib.request
from email.message import Message
from urllib.parse import parse_qs

import pytest

from splunk_migration.client import (
    ReadOnlyViolation,
    SplunkClient,
    SplunkError,
    to_form_value,
)
from splunk_migration.transport import URL, Request, UrllibTransport, make_ssl_context

from .conftest import DST, SRC


def test_login_sets_session_and_version(router, src):
    assert src.version == "8.0.2"
    assert router.calls.last.request.headers["Authorization"] == "Splunk sess"
    login = router.calls[0].request
    assert login.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert parse_qs(login.content.decode()) == {"username": ["admin"], "password": ["x"], "output_mode": ["json"]}


def test_never_uses_proxy(monkeypatch):
    """即使環境變數設了公司 proxy，連 Splunk 也不走 proxy。"""
    monkeypatch.setenv("HTTPS_PROXY", "http://10.101.175.201:8080")
    def proxy_handlers(opener):
        return [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler) and h.proxies]

    # 對照組：urllib 預設會讀 HTTPS_PROXY
    assert proxy_handlers(urllib.request.build_opener())
    # 本工具的 transport：完全沒有會走 proxy 的 handler
    assert proxy_handlers(UrllibTransport().opener) == []


def test_tls_contexts(tmp_path):
    assert make_ssl_context(True).verify_mode == ssl.CERT_REQUIRED
    assert make_ssl_context(True).check_hostname is True
    relaxed = make_ssl_context(True, check_hostname=False)
    assert relaxed.verify_mode == ssl.CERT_REQUIRED and relaxed.check_hostname is False  # 仍驗證憑證鏈
    insecure = make_ssl_context(False)
    assert insecure.verify_mode == ssl.CERT_NONE and insecure.check_hostname is False
    with pytest.raises((FileNotFoundError, ssl.SSLError, OSError)):
        make_ssl_context(str(tmp_path / "missing.pem"))


def test_list_values_become_repeated_fields(router, dst):
    route = router.post(f"{DST}/services/authentication/users").respond(json={})
    dst.post("/services/authentication/users", {"name": "a", "roles": ["power", "user"], "force_change_pass": True})
    sent = parse_qs(route.calls.last.request.content.decode())
    assert sent["roles"] == ["power", "user"] and sent["force_change_pass"] == ["1"]


def test_transport_converts_http_errors(monkeypatch):
    def fake_open(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", Message(), io.BytesIO(b'{"messages":[]}'))

    t = UrllibTransport()
    monkeypatch.setattr(t.opener, "open", fake_open)
    r = t.send(Request("GET", URL(f"{DST}/services/x"), {}, b""))
    assert r.status_code == 404 and r.json() == {"messages": []}


def test_source_is_read_only(router, src):
    """舊主機一律唯讀：任何設定寫入都會在送出前被擋下。"""
    with pytest.raises(ReadOnlyViolation):
        src.post(src.ns("configs/conf-macros", "nobody", "search"), {"name": "x"})
    with pytest.raises(ReadOnlyViolation):
        src.delete(src.ns("storage/collections/data", "nobody", "search", "c"))
    with pytest.raises(ReadOnlyViolation):
        src.post_json("/servicesNS/nobody/search/storage/collections/data/c/batch_save", [])


def test_search_endpoint_follows_version(router, src, dst):
    """8.0.2 沒有 Search API v2；10.x 預設停用 v1。"""
    assert src.search_path().endswith("/search/jobs/export")
    assert "/v2/" not in src.search_path()
    assert dst.search_path().endswith("/search/v2/jobs/export")


def test_read_only_allows_search(router, src):
    router.post(f"{SRC}/servicesNS/nobody/search/search/jobs/export").respond(text="a,b\n1,2\n")
    assert src.search_csv("| inputlookup x.csv") == "a,b\n1,2\n"


def test_search_json_parses_stream_and_errors(router, dst):
    router.post(f"{DST}/servicesNS/nobody/search/search/v2/jobs/export").respond(
        text='{"preview":false,"result":{"a":"1"}}\n{"preview":false,"result":{"a":"2"}}\n'
    )
    assert dst.search_json("| makeresults") == [{"a": "1"}, {"a": "2"}]


def test_error_message_extracted(router, dst):
    router.get(f"{DST}/services/nope").respond(404, json={"messages": [{"type": "ERROR", "text": "Not Found"}]})
    with pytest.raises(SplunkError) as ei:
        dst.get_json("/services/nope")
    assert ei.value.status == 404 and "Not Found" in str(ei.value)
    assert dst.exists("/services/nope") is False


def test_names_are_url_quoted():
    assert SplunkClient.ns("data/inputs/monitor", "nobody", "search", "/var/log/a b") == \
        "/servicesNS/nobody/search/data/inputs/monitor/%2Fvar%2Flog%2Fa%20b"


def test_form_values():
    assert to_form_value(True) == "1"
    assert to_form_value(None) == ""
    assert to_form_value(["a", 1]) == ["a", "1"]
