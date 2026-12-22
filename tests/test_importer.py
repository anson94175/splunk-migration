from urllib.parse import parse_qs

from splunk_migration.catalog import KIND_BY_NAME
from splunk_migration.importer import Schema, filter_payload, import_kind
from splunk_migration.results import Results

from .conftest import DST, entry, feed, writes

K = KIND_BY_NAME
VIEWS = f"{DST}/servicesNS/-/-/data/ui/views"


def rec(name, content, app="search", owner="nobody", sharing="app"):
    return {"kind": "views", "name": name, "app": app, "owner": owner, "sharing": sharing,
            "perms": {"read": ["*"], "write": ["admin", "power"]}, "content": content,
            "orig_disabled": False, "warnings": [], "manual": []}


def form(request):
    return {k: v if len(v) > 1 else v[0] for k, v in parse_qs(request.content.decode()).items()}


def mock_new(router, fields):
    router.get(f"{DST}/servicesNS/nobody/search/data/ui/views/_new").respond(
        json={"entry": [{"name": "_new", "fields": fields}]}
    )


def test_dry_run_never_writes(router, dst):
    router.get(VIEWS).respond(json=feed([]))
    mock_new(router, {"required": ["eai:data"], "optional": []})
    res = Results()
    import_kind(dst, K["views"], [rec("d1", {"eai:data": "<dashboard/>"})], res, apply=False, overwrite=False, apps={"search"})
    assert writes(router, DST) == []
    assert res.items[0]["action"] == "planned_create"


def test_fields_rejected_by_target_are_dropped_and_reported(router, dst):
    """10.6 不接受的欄位不會造成匯入失敗，而且會出現在報告中。"""
    router.get(VIEWS).respond(json=feed([]))
    mock_new(router, {"required": ["eai:data"], "optional": [], "wildcard": []})
    create = router.post(f"{DST}/servicesNS/nobody/search/data/ui/views").respond(json={})
    acl = router.post(f"{DST}/servicesNS/nobody/search/data/ui/views/d1/acl").respond(json={})
    res = Results()
    import_kind(dst, K["views"], [rec("d1", {"eai:data": "<dashboard/>", "isDashboard": "1"})], res,
                apply=True, overwrite=False, apps={"search"})
    sent = form(create.calls.last.request)
    assert sent["name"] == "d1" and sent["eai:data"] == "<dashboard/>" and "isDashboard" not in sent
    assert res.items[0]["action"] == "created" and res.items[0]["dropped"] == ["isDashboard"]
    a = form(acl.calls.last.request)
    assert a["sharing"] == "app" and a["perms.write"] == "admin,power" and a["owner"] == "nobody"


def test_rerun_skips_existing_and_overwrite_updates(router, dst):
    """重複執行 import 不會產生重複物件；--overwrite 時改為更新。"""
    router.get(VIEWS).respond(json=feed([entry("d1", {"eai:data": "old"})]))
    mock_new(router, {"required": ["eai:data"]})
    update = router.post(f"{DST}/servicesNS/nobody/search/data/ui/views/d1").respond(json={})
    router.post(f"{DST}/servicesNS/nobody/search/data/ui/views/d1/acl").respond(json={})
    r = [rec("d1", {"eai:data": "new"})]

    res = Results()
    import_kind(dst, K["views"], r, res, apply=True, overwrite=False, apps={"search"})
    assert res.items[0]["action"] == "skipped_exists"
    assert writes(router, DST) == []

    res = Results()
    import_kind(dst, K["views"], r, res, apply=True, overwrite=True, apps={"search"})
    assert res.items[0]["action"] == "updated"
    assert "name" not in form(update.calls.last.request)


def test_private_object_created_in_owner_namespace(router, dst):
    router.get(VIEWS).respond(json=feed([]))
    router.get(f"{DST}/servicesNS/nobody/search/data/ui/views/_new").respond(404)
    create = router.post(f"{DST}/servicesNS/alice/search/data/ui/views").respond(json={})
    acl = router.post(f"{DST}/servicesNS/alice/search/data/ui/views/mine/acl").respond(json={})
    res = Results()
    import_kind(dst, K["views"], [rec("mine", {"eai:data": "x"}, owner="alice", sharing="user")], res,
                apply=True, overwrite=False, apps={"search"})
    assert create.called and res.items[0]["action"] == "created"
    assert "perms.read" not in form(acl.calls.last.request)


def test_missing_app_is_skipped(router, dst):
    router.get(VIEWS).respond(json=feed([]))
    res = Results()
    import_kind(dst, K["views"], [rec("d1", {"eai:data": "x"}, app="TA-old")], res, apply=True, overwrite=False, apps={"search"})
    assert res.items[0]["action"] == "skipped_missing_app"
    assert writes(router, DST) == []


def test_conf_kind_posts_all_keys(router, dst):
    router.get(f"{DST}/servicesNS/-/-/configs/conf-macros").respond(json=feed([]))
    create = router.post(f"{DST}/servicesNS/nobody/search/configs/conf-macros").respond(json={})
    router.post(f"{DST}/servicesNS/nobody/search/configs/conf-macros/m%281%29/acl").respond(json={})
    r = rec("m(1)", {"definition": "index=$x$", "args": "x"})
    r["kind"] = "macros"
    res = Results()
    import_kind(dst, K["macros"], [r], res, apply=True, overwrite=False, apps={"search"})
    assert form(create.calls.last.request)["args"] == "x"
    assert res.items[0]["action"] == "created"


def test_schema_wildcard_patterns():
    schema = Schema(frozenset({"name"}), (__import__("re").compile(r"field\..*"),))
    keep, dropped = filter_payload({"field.a": "string", "replicate": "0"}, schema)
    assert keep == {"field.a": "string"} and dropped == ["replicate"]
