from splunk_migration.catalog import KIND_BY_NAME
from splunk_migration.store import read_json, write_json
from splunk_migration.transform import strip_defaults, transform_entries, transform_run

from .conftest import entry

K = KIND_BY_NAME


def test_only_custom_objects_are_migrated():
    """管理者匯出時，只拿到本機自訂的物件，不含 default 層與 [default] stanza。"""
    entries = [
        entry("my_macro", {"definition": "index=web"}, removable=True),
        entry("shipped_macro", {"definition": "x"}, removable=False),
        entry("default", {"definition": ""}, app="system"),
    ]
    recs, skipped = transform_entries(K["macros"], entries, None, set())
    assert [r["name"] for r in recs] == ["my_macro"]
    assert skipped == 2


def test_inherited_default_values_are_stripped():
    defaults = {"dispatch.earliest_time": "", "cron_schedule": "", "alert.track": "0"}
    content = {"search": "index=a", "dispatch.earliest_time": "", "alert.track": "1", "cron_schedule": ""}
    assert strip_defaults(content, defaults) == {"search": "index=a", "alert.track": "1"}


def test_saved_searches_imported_disabled_but_remember_origin():
    entries = [
        entry("alert_on", {"search": "x", "disabled": "0"}),
        entry("alert_off", {"search": "y", "disabled": "1"}),
    ]
    recs, _ = transform_entries(K["savedsearches"], entries, None, set())
    by = {r["name"]: r for r in recs}
    assert all(r["content"]["disabled"] == "1" for r in recs)
    assert by["alert_on"]["orig_disabled"] is False
    assert by["alert_off"]["orig_disabled"] is True


def test_orphan_owner_becomes_nobody():
    entries = [
        entry("private_report", {"search": "x"}, owner="ghost", sharing="user"),
        entry("alice_report", {"search": "x"}, owner="alice", sharing="user"),
    ]
    recs, _ = transform_entries(K["savedsearches"], entries, None, {"alice"})
    by = {r["name"]: r for r in recs}
    assert by["private_report"]["owner"] == "nobody"
    assert by["private_report"]["sharing"] == "app"
    assert any("孤兒" in w for w in by["private_report"]["warnings"])
    assert by["alice_report"]["owner"] == "alice" and by["alice_report"]["sharing"] == "user"


def test_index_paths_use_new_host_defaults():
    entries = [
        entry("web", {"homePath": "/data/hot/web/db", "coldPath": "$SPLUNK_DB/web/colddb",
                      "homePath_expanded": "/data/hot/web/db", "frozenTimePeriodInSecs": "7776000"}, removable=False),
        entry("main", {"homePath": "$SPLUNK_DB/defaultdb/db"}),
        entry("_internal", {}),
    ]
    recs, _ = transform_entries(K["indexes"], entries, None, set())
    assert [r["name"] for r in recs] == ["web"]
    c = recs[0]["content"]
    assert "homePath" not in c and "coldPath" not in c and "homePath_expanded" not in c
    assert c["frozenTimePeriodInSecs"] == "7776000"
    assert len([w for w in recs[0]["warnings"] if "自訂路徑" in w]) == 1  # 只有 homePath 是自訂


def test_dashboard_compatibility_warnings():
    xml = '<dashboard script="custom.js"><label>x</label></dashboard>'
    recs, _ = transform_entries(K["views"], [entry("d1", {"eai:data": xml, "eai:acl": {}})], None, set())
    w = " ".join(recs[0]["warnings"])
    assert "JavaScript" in w and 'version="1.1"' in w
    assert "eai:data" in recs[0]["content"] and "eai:acl" not in recs[0]["content"]


def test_inputs_rules():
    entries = [
        entry("monitor:///var/log/app.log", {"index": "app", "disabled": "0"}),
        entry("http://ci_token", {"token": "11111111-2222", "index": "ci"}, app="splunk_httpinput"),
        entry("script://./bin/poll.py", {"interval": "60"}),
    ]
    recs, _ = transform_entries(K["inputs"], entries, None, set())
    by = {r["name"]: r for r in recs}
    assert by["monitor:///var/log/app.log"]["manual"]
    assert by["http://ci_token"]["content"]["token"] == "11111111-2222"
    assert by["http://ci_token"]["content"]["disabled"] == "1"
    assert any("Python" in w for w in by["script://./bin/poll.py"]["warnings"])


def test_transform_run_end_to_end(tmp_path):
    raw = tmp_path / "raw"
    write_json(raw / "users.json", [entry("alice", {"type": "Splunk", "roles": ["user"]})])
    write_json(raw / "inputs.json", [
        entry("monitor:///var/log/a.log", {"disabled": "0"}),
        entry("monitor:///var/log/b.log", {"disabled": "1"}),
        entry("udp://514", {"disabled": "0"}),
    ])
    write_json(raw / "savedsearches.json", [entry("r1", {"search": "x", "alert.track": "0"})])
    write_json(raw / "_defaults" / "savedsearches.json", {"alert.track": "0"})
    write_json(raw / "authentication.json", [entry("authentication", {"authType": "Splunk"})])

    summary = transform_run(tmp_path)

    assert summary["savedsearches"]["custom"] == 1
    assert read_json(tmp_path / "converted" / "savedsearches.json")[0]["content"] == {"search": "x", "disabled": "1"}
    confirm = (tmp_path / "cutover-confirm.txt").read_text(encoding="utf-8")
    assert "# search\tmonitor:///var/log/a.log" in confirm
    assert "b.log" not in confirm  # 來源原本就停用的不列入
    assert "udp://514" not in confirm  # 網路 input 不需人工勾選
