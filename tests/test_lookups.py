from urllib.parse import parse_qs

from splunk_migration.handlers import lookups
from splunk_migration.results import Results
from splunk_migration.store import write_json

from .conftest import DST, entry, feed

FILES = f"{DST}/servicesNS/-/-/data/lookup-table-files"
SEARCH = f"{DST}/servicesNS/nobody/search/search/v2/jobs/export"

CSV = 'host,owner\nweb01,"Lin, A"\nweb02,"say ""hi"""\n'


def setup_run(tmp_path, text=CSV):
    (tmp_path / "raw" / "lookups").mkdir(parents=True)
    (tmp_path / "raw" / "lookups" / "hosts.csv").write_text(text, encoding="utf-8")
    write_json(tmp_path / "converted" / "lookups.json", [{
        "kind": "lookups", "name": "hosts.csv", "app": "search", "owner": "nobody", "sharing": "app",
        "perms": {"read": ["*"], "write": ["admin"]}, "content": {}, "file": "lookups/hosts.csv",
        "orig_disabled": False, "warnings": [], "manual": [],
    }])


def searches(route):
    return [parse_qs(c.request.content.decode())["search"][0] for c in route.calls]


def test_chunks_keep_header_and_respect_size():
    text = "k,v\n" + "".join(f"{i},{'x' * 20}\n" for i in range(50))
    parts = lookups.chunks(text, 200)
    assert len(parts) > 1
    assert all(p.startswith("k,v\n") for p in parts)
    assert all(len(p.encode()) <= 200 for p in parts)
    assert sum(len(p.splitlines()) - 1 for p in parts) == 50


def test_spl_escapes_quotes_and_backslashes():
    spl = lookups.build_spl('a,b\n"x\\y",1', "f.csv", append=False)
    assert spl.startswith('| makeresults format=csv data="a,b\n\\"x\\\\y\\",1"')
    assert spl.endswith('| outputlookup append=false "f.csv"')


def test_unchanged_lookup_is_skipped(router, dst, tmp_path):
    """演練後再次匯入：內容沒變的 lookup 不動。"""
    setup_run(tmp_path)
    router.get(FILES).respond(json=feed([entry("hosts.csv")]))
    s = router.post(SEARCH).respond(text=CSV.replace("\n", "\r\n"))
    res = Results()
    lookups.import_(dst, tmp_path, res, apply=True, overwrite=True, chunk_bytes=10_000, target_apps={"search"})
    assert res.items[0]["action"] == "unchanged"
    assert searches(s) == ['| inputlookup "hosts.csv"']


def test_changed_lookup_replaced_whole_when_overwrite(router, dst, tmp_path):
    """內容有變：整份取代，第一批 append=false，其餘 append=true。"""
    big = "k,v\n" + "".join(f"{i},{'x' * 30}\n" for i in range(20))
    setup_run(tmp_path, big)
    router.get(FILES).respond(json=feed([entry("hosts.csv")]))
    s = router.post(SEARCH).respond(text="k,v\n0,old\n")
    router.post(f"{DST}/servicesNS/nobody/search/data/lookup-table-files/hosts.csv/acl").respond(json={})

    res = Results()
    lookups.import_(dst, tmp_path, res, apply=True, overwrite=False, chunk_bytes=10_000, target_apps={"search"})
    assert res.items[0]["action"] == "skipped_exists"

    res = Results()
    lookups.import_(dst, tmp_path, res, apply=True, overwrite=True, chunk_bytes=200, target_apps={"search"})
    writes = [q for q in searches(s) if "outputlookup" in q]
    assert len(writes) > 1
    assert "append=false" in writes[0] and all("append=true" in w for w in writes[1:])
    assert res.items[0]["action"] == "updated"


def test_new_lookup_created(router, dst, tmp_path):
    setup_run(tmp_path)
    router.get(FILES).respond(json=feed([]))
    s = router.post(SEARCH).respond(text="")
    acl = router.post(f"{DST}/servicesNS/nobody/search/data/lookup-table-files/hosts.csv/acl").respond(json={})
    res = Results()
    lookups.import_(dst, tmp_path, res, apply=True, overwrite=False, chunk_bytes=10_000, target_apps={"search"})
    assert res.items[0]["action"] == "created" and acl.called
    assert len(searches(s)) == 1 and "append=false" in searches(s)[0]


def test_digest_ignores_line_endings():
    assert lookups.digest("a,b\r\n1,2\r\n") == lookups.digest("a,b\n1,2")
