"""整段 export 對舊主機只發出 GET 與唯讀搜尋。"""

from splunk_migration.exporter import export_all
from splunk_migration.sources import collect, is_ip
from splunk_migration.store import read_json

from .conftest import SRC, entry, feed
from .fake_http import response


def test_export_only_reads_source(router, src, tmp_path):
    def handler(request):
        path = request.url.path
        if path.endswith("/search/jobs/export"):
            return response(200, text="host,owner\nweb01,ops\n")
        if path.endswith("/storage/collections/config"):
            return response(200, json=feed([entry("assets")]))
        if "/storage/collections/data/" in path:
            return response(200, json=[{"_key": "1", "ip": "10.0.0.1"}])
        if path.endswith("/data/lookup-table-files"):
            return response(200, json=feed([entry("hosts.csv"), entry("geo.kmz")]))
        if path.endswith("/configs/conf-savedsearches"):
            return response(200, json=feed([entry("r1", {"search": "x"}),
                                                  entry("default", {"alert.track": "0"}, app="system")]))
        if path.endswith("/configs/conf-props"):
            return response(500, json={"messages": [{"type": "ERROR", "text": "boom"}]})
        return response(200, json=feed([]))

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


def test_syslog_sources_and_collect_sources_writes_both_csv(router, src, tmp_path):
    from splunk_migration.cli import _collect_sources

    def handler(request):
        body = request.content.decode()
        if "tstats" in body:  # syslog 清單
            return response(200, text='{"preview":false,"result":{"source":"udp:514","host":"10.2.0.1","events":"9"}}\n'
                                      '{"preview":false,"result":{"source":"udp:514","host":"fw01","events":"3"}}\n')
        return response(200, text="")  # 沒有 forwarder

    router.post(f"{SRC}/servicesNS/nobody/search/search/jobs/export").mock(side_effect=handler)
    _collect_sources(src, 24, tmp_path, suffix="-t")

    syslog = (tmp_path / "syslog_sources-t.csv").read_text(encoding="utf-8-sig").splitlines()
    assert syslog[0] == "source,host,events,last_seen,host_is_ip"
    assert syslog[1:] == ["udp:514,10.2.0.1,9,,Y", "udp:514,fw01,3,,"]
    assert (tmp_path / "sources-t.csv").read_text(encoding="utf-8-sig").strip() == (
        "sourceIp,hostname,fwdType,version,last_seen,total_kb,hostname_is_ip")


def test_export_skips_builtin_lookups_and_lists_all_index_types(router, src, tmp_path):
    def handler(request):
        path = request.url.path
        if path.endswith("/search/jobs/export"):
            return response(200, text="a\n1\n")
        if path.endswith("/data/lookup-table-files"):
            return response(200, json=feed([entry("geo_countries.kmz"), entry("geo_us_states.kmz"), entry("mine.csv")]))
        return response(200, json=feed([]))

    router.route(host="src.example").mock(side_effect=handler)
    export_all(src, tmp_path, log=lambda _: None)

    names = [i["entry"]["name"] for i in read_json(tmp_path / "raw" / "lookups.json")]
    assert names == ["mine.csv"]
    idx_calls = [c.request for c in router.calls if c.request.url.path.endswith("/data/indexes")]
    assert idx_calls and b"datatype=all" in idx_calls[0].url.raw_path