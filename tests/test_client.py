import pytest

from splunk_migration.client import (
    ReadOnlyViolation,
    SplunkClient,
    SplunkError,
    to_form_value,
)

from .conftest import DST, SRC


def test_login_sets_session_and_version(router, src):
    assert src.version == "8.0.2"
    assert src._http.headers["Authorization"] == "Splunk sess"


def test_never_uses_proxy_env(router):
    c = SplunkClient(SRC, "a", "b")
    assert c._http.trust_env is False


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
