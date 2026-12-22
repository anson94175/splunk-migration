"""整段 export 對舊主機只發出 GET 與唯讀搜尋。"""

import httpx

from splunk_migration.exporter import export_all
from splunk_migration.sources import collect, is_ip
from splunk_migration.store import read_json

from .conftest import SRC, entry, feed


def test_export_only_reads_source(router, src, tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/search/jobs/export"):
            return httpx.Response(200, text="host,owner\nweb01,ops\n")
        if path.endswith("/storage/collections/config"):
            return httpx.Response(200, json=feed([entry("assets")]))
        if "/storage/collections/data/" in path:
            return httpx.Response(200, json=[{"_key": "1", "ip": "10.0.0.1"}])
        if path.endswith("/data/lookup-table-files"):
            return httpx.Response(200, json=feed([entry("hosts.csv"), entry("geo.kmz")]))
        if path.endswith("/configs/conf-savedsearches"):
            return httpx.Response(200, json=feed([entry("r1", {"search": "x"}),
                                                  entry("default", {"alert.track": "0"}, app="system")]))
        if path.endswith("/configs/conf-props"):
            return httpx.Response(500, json={"messages": [{"type": "ERROR", "text": "boom"}]})
        return httpx.Response(200, json=feed([]))

    router.route(host="src.example").mock(side_effect=handler)
    result = export_all(src, tmp_path, log=lambda _: None)

    non_get = [c.request for c in router.calls if c.request.method != "GET"]
    assert {r.url.path for r in non_get} <= {"/services/auth/login", "/servicesNS/nobody/search/search/jobs/export"}

    raw = tmp_path / "raw"
    assert read_json(raw / "_defaults" / "savedsearches.json") == {"alert.track": "0"}
    assert (raw / "lookups" / "search" / "nobody" / "hosts.csv").read_text(encoding="utf-8").startswith("host,owner")
    idx = {i["entry"]["name"]: i for i in read_json(raw / "lookups.json")}
    assert idx["geo.kmz"]["error"]
    assert read_json(raw / "kvstore_data.json")[0]["count"] == 1
    assert "props" in result["errors"]  # 單一類別失敗不會中斷整批匯出


def test_sources_marks_ip_hostnames(router, src):
    router.post(f"{SRC}/servicesNS/nobody/search/search/jobs/export").respond(
        text='{"preview":false,"result":{"sourceIp":"10.1.1.5","hostname":"web01"}}\n'
             '{"preview":false,"result":{"sourceIp":"10.1.1.6","hostname":"10.1.1.6"}}\n'
    )
    rows = collect(src, 1)
    assert [r["hostname_is_ip"] for r in rows] == ["", "Y"]
    assert is_ip("fe80::1") and not is_ip("splunk.example.com")
