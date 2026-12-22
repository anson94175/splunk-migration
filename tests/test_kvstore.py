import json

from splunk_migration.handlers import kvstore
from splunk_migration.results import Results
from splunk_migration.store import write_json

from .conftest import DST, SRC

DATA = f"{DST}/servicesNS/nobody/search/storage/collections/data/assets"


def setup_run(tmp_path, docs):
    write_json(tmp_path / "raw" / "kvstore" / "search" / "assets.json", docs)
    write_json(tmp_path / "converted" / "kvstore_data.json", [
        {"app": "search", "name": "assets", "file": "kvstore/search/assets.json", "count": len(docs), "error": None}
    ])


DOCS = [{"_key": str(i), "_user": "nobody", "ip": f"10.0.0.{i}"} for i in range(5)]


def test_fetch_all_paginates(router, src):
    route = router.get(f"{SRC}/servicesNS/nobody/search/storage/collections/data/assets")
    route.side_effect = [
        __import__("httpx").Response(200, json=DOCS[:2]),
        __import__("httpx").Response(200, json=DOCS[2:4]),
        __import__("httpx").Response(200, json=DOCS[4:]),
    ]
    assert kvstore.fetch_all(src, "search", "assets", page=2) == DOCS
    assert route.call_count == 3


def test_default_is_upsert_with_keys(router, dst, tmp_path):
    """預設保留 _key 做 upsert：重跑不會產生重複資料，也不清空。"""
    setup_run(tmp_path, DOCS)
    delete = router.delete(DATA).respond(json={})
    save = router.post(f"{DATA}/batch_save").respond(json=[])
    res = Results()
    kvstore.import_(dst, tmp_path, res, apply=True, overwrite=False, batch_size=2, target_apps={"search"})
    assert not delete.called
    assert save.call_count == 3
    sent = [d for c in save.calls for d in json.loads(c.request.content)]
    assert [d["_key"] for d in sent] == ["0", "1", "2", "3", "4"]
    assert all("_user" not in d for d in sent)


def test_overwrite_clears_then_writes(router, dst, tmp_path):
    """--overwrite：先清空目標 collection，再完整寫入。"""
    setup_run(tmp_path, DOCS)
    order = []
    router.delete(DATA).mock(side_effect=lambda r: order.append("delete") or __import__("httpx").Response(200))
    router.post(f"{DATA}/batch_save").mock(side_effect=lambda r: order.append("save") or __import__("httpx").Response(200, json=[]))
    res = Results()
    kvstore.import_(dst, tmp_path, res, apply=True, overwrite=True, batch_size=500, target_apps={"search"})
    assert order == ["delete", "save"]
    assert res.items[0]["action"] == "written"


def test_dry_run(router, dst, tmp_path):
    setup_run(tmp_path, DOCS)
    res = Results()
    kvstore.import_(dst, tmp_path, res, apply=False, overwrite=True, batch_size=500, target_apps={"search"})
    assert res.items[0]["action"] == "planned_write" and "先清空" in res.items[0]["detail"]
    assert not [c for c in router.calls if c.request.method != "GET" and "login" not in str(c.request.url)]
