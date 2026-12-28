"""使用者故事：新主機有不完整的手動設定，以舊主機為準覆蓋，再驗證、切換、退回。

FakeSplunk 是會保存狀態的假新主機，讓 import → verify → cutover → rollback 走完整流程。
"""

import json
from urllib.parse import parse_qsl, unquote

import pytest

from splunk_migration.config import Endpoint, Settings
from splunk_migration.cutover import cutover, rollback
from splunk_migration.importer import import_all
from splunk_migration.overwrite import BackupError, leftover_resets
from splunk_migration.report import import_report, verify_report
from splunk_migration.store import write_json
from splunk_migration.transform import transform_run
from splunk_migration.verify import is_clean, verify

from .conftest import DST, entry, feed, writes
from .fake_http import response

NAME = "當日log量百分比已超過80%"
AMAP = {"mattermost": {"to": "better_webhook", "params": {"param.url": "https://mm/hooks/NEW"}}}


DEFAULT_10X = {"alert.suppress.period": "", "cron_schedule": "", "schedule_as": "auto", "durable.lag_time": "0",
               "dispatch.allow_partial_results": "1", "action.email.pdf.footer_enabled": "1"}  # 後四個是 10.x 新增的
NEW_10X = {k: v for k, v in DEFAULT_10X.items() if v}


class FakeSplunk:
    """和真的 Splunk 一樣：清單不包含 [default]，要另外查。default_api 決定哪個端點查得到。"""

    default_api = "configs"
    alert_actions = ()

    def __init__(self, router):
        self.conf = {"savedsearches": [], "inputs": []}
        self.lookup_csv = None
        router.route(host="dst.example").mock(side_effect=self.handle)

    def find(self, conf, name, app="search"):
        return next(e for e in self.conf[conf] if e["name"] == name and e["acl"]["app"] == app)

    def handle(self, req):
        parts = [unquote(p) for p in req.url.raw_path.decode().split("?")[0].strip("/").split("/")]
        form = dict(parse_qsl(req.content.decode(), keep_blank_values=True)) if req.method == "POST" else {}
        form.pop("output_mode", None)
        if parts[-1] == "local":
            return response(200, json=feed([entry("search"), entry("launcher")]))
        if parts[-1] == "users":
            return response(200, json=feed([entry("admin")]))
        if parts[-1] == "lookup-table-files":
            return response(200, json=feed([entry("p.csv")] if self.lookup_csv else []))
        if parts[-1] == "export":
            return response(200, text=self.lookup_csv if "inputlookup" in form["search"] and "outputlookup" not in form["search"] else "")
        if parts[-1] in {"enable", "disable"}:
            conf = "savedsearches" if "saved" in parts else "inputs"
            name = parts[-2] if conf == "savedsearches" else f"{parts[-3]}://{parts[-2]}"
            self.find(conf, name, parts[2])["content"]["disabled"] = "0" if parts[-1] == "enable" else "1"
            return response(200, json={})
        if parts[-1] == "conf-alert_actions":
            return response(200, json=feed(self.alert_actions)) if self.alert_actions else response(403, json={})
        if parts[-1] == "default" and req.method == "GET":
            if self.default_api != ("configs" if "configs" in parts else "properties"):
                return response(404, json={"messages": [{"text": "not found"}]})
            if self.default_api == "configs":
                return response(200, json=feed([entry("default", DEFAULT_10X, app="system", removable=False)]))
            return response(200, json=feed([{"name": k, "content": v} for k, v in DEFAULT_10X.items()]))
        if parts[3] != "configs" or parts[4][5:] not in self.conf:
            return response(200, json=feed([]))
        items = self.conf[parts[4][5:]]
        if req.method == "GET":
            return response(200, json=feed(items))
        if parts[-1] == "acl":
            self.find(parts[4][5:], parts[5], parts[2])["acl"]["owner"] = form["owner"]
        elif len(parts) == 5:
            items.append(entry(form.pop("name"), form, app=parts[2]))
        else:
            self.find(parts[4][5:], parts[5], parts[2])["content"].update(form)
        return response(200, json={})


@pytest.fixture
def splunk(router, dst):
    s = FakeSplunk(router)
    s.conf["savedsearches"].append(entry(NAME, {
        "search": "index=old", "cron_schedule": "*/1 * * * *", "alert.suppress.period": "60s", "disabled": "0",
        "action.better_webhook": "1", "action.better_webhook.param.url": "https://mm/hooks/HAND-MADE",
        "action.webhook": "1", "action.old_chat": "1", "action.old_chat.param.header": "Bearer HAND",
        **NEW_10X}, owner="jimmy"))
    s.conf["inputs"].append(entry("udp://514", {"sourcetype": "wrong", "disabled": "0"}, app="launcher"))
    return s


@pytest.fixture
def run_dir(tmp_path):
    raw = tmp_path / "raw"
    # 舊主機沒有自訂 alert.suppress.period（等於預設值），transform 會去掉它
    write_json(raw / "_defaults" / "savedsearches.json", {"alert.suppress.period": ""})
    write_json(raw / "savedsearches.json", [
        entry(NAME, {"search": "index=_internal", "cron_schedule": "*/10 * * * *", "alert.suppress.period": "",
                     "disabled": "0", "action.mattermost": "1", "action.mattermost.param.header": "Bearer OLD"}),
        entry("只在舊主機", {"search": "index=net", "disabled": "0"})])
    write_json(raw / "inputs.json", [entry("udp://514", {"sourcetype": "syslog", "disabled": "0"}, app="launcher")])
    write_json(raw / "users.json", [])
    transform_run(tmp_path, AMAP)
    return tmp_path


def run_import(dst, run_dir, *, apply=True, overwrite=True, only=None):
    ep = Endpoint("https://x:8089", "a", "b", True)
    s = Settings(ep, ep, "8.0.2", "10.6.2.5", 100000, 500, run_dir, skip_steps=frozenset({"users", "auth"}))
    return import_all(dst, run_dir, s, apply=apply, overwrite=overwrite, reset_passwords=False, only=only,
                      log=lambda _: None)


def test_old_host_wins_then_cutover_and_rollback(router, dst, splunk, run_dir):
    before = verify(dst, run_dir)
    assert not is_clean(before)
    diff = before["savedsearches"]["content_diff"][0]
    assert diff["target"] == f"search/{NAME}" and {"cron_schedule", "alert.suppress.period", "action.webhook"} <= set(diff["fields"])
    assert "HAND-MADE" not in verify_report(before)  # 報告只列欄位名稱

    res = run_import(dst, run_dir)
    assert res.errors() == []
    hit = splunk.find("savedsearches", NAME)
    c = hit["content"]
    assert (c["search"], c["cron_schedule"], c["alert.suppress.period"]) == ("index=_internal", "*/10 * * * *", "")
    assert c["action.better_webhook.param.url"] == "https://mm/hooks/NEW" and c["action.webhook"] == "0"
    assert {k: c[k] for k in NEW_10X} == NEW_10X  # 10.x 預設值不動
    assert "HAND" not in json.dumps(c) and "OLD" not in json.dumps(c) and hit["acl"]["owner"] == "nobody"
    assert c["disabled"] == "1"  # alert 停用到 cutover
    udp = splunk.find("inputs", "udp://514", "launcher")["content"]
    assert udp == {"sourcetype": "syslog", "disabled": "0"}  # 內容覆蓋，但收 syslog 不中斷

    md = import_report(res, apply=True, overwrite=True)
    assert "action.webhook" in md and "schedule_as" not in md and "維持啟用的 input（1）" in md
    after = verify(dst, run_dir)
    assert is_clean(after), after

    cutover(dst, run_dir, apply=True)
    assert splunk.find("savedsearches", NAME)["content"]["disabled"] == "0"
    rollback(dst, run_dir, apply=True)
    assert splunk.find("savedsearches", NAME)["content"]["disabled"] == "1"
    assert udp["disabled"] == "0"


def test_original_target_settings_are_backed_up_before_first_write(router, dst, splunk, run_dir):
    seen = []
    inner = splunk.handle

    def spy(req):
        if req.method == "POST" and "/configs/" in req.url.path:
            seen.append(len(list(run_dir.glob("overwritten-*.json"))))
        return inner(req)

    router.routes[-1].side_effect = spy
    run_import(dst, run_dir)
    assert seen and all(n == 1 for n in seen)
    data = json.loads(next(run_dir.glob("overwritten-*.json")).read_text(encoding="utf-8"))
    saved = data["savedsearches"]
    assert [e["name"] for e in saved] == [NAME]  # 只備份會被覆蓋的物件
    assert saved[0]["content"]["alert.suppress.period"] == "60s" and saved[0]["acl"]["owner"] == "jimmy"
    assert data["inputs"][0]["content"]["sourcetype"] == "wrong"


def test_lookup_content_is_backed_up(router, dst, splunk, run_dir):
    splunk.lookup_csv = "ip\n1.1.1.1\n"
    (run_dir / "raw" / "p.csv").write_text("ip\n2.2.2.2\n", encoding="utf-8")
    write_json(run_dir / "converted" / "lookups.json", [
        {"kind": "lookups", "name": "p.csv", "app": "search", "owner": "nobody", "sharing": "app", "perms": {},
         "content": {}, "file": "p.csv", "warnings": [], "manual": []}])
    run_import(dst, run_dir, only={"lookups"})
    data = json.loads(next(run_dir.glob("overwritten-*.json")).read_text(encoding="utf-8"))
    assert list(data) == ["lookups"] and data["lookups"][0]["csv"] == "ip\n1.1.1.1\n"


def test_backup_failure_writes_nothing(router, dst, splunk, run_dir, monkeypatch):
    def fail(*_):
        raise OSError("disk full")

    monkeypatch.setattr("splunk_migration.overwrite.write_json", fail)
    with pytest.raises(BackupError, match="沒有寫入任何設定"):
        run_import(dst, run_dir)
    assert writes(router, DST) == []


def test_dry_run_writes_nothing_and_shows_resets(router, dst, splunk, run_dir):
    res = run_import(dst, run_dir, apply=False)
    assert writes(router, DST) == [] and not list(run_dir.glob("overwritten-*.json"))
    item = next(i for i in res.items if i["target"] == f"search/{NAME}")
    assert item["action"] == "planned_update" and "alert.suppress.period" in item["reset"]


def test_syslog_enabled_in_another_app_is_not_interrupted(router, dst, splunk, run_dir):
    """舊主機的 udp://514 在 launcher；新主機手動建在 search，兩份同名 stanza 會互相影響。"""
    splunk.conf["inputs"] = [entry("udp://:514", {"disabled": "0"}, app="search"),
                             entry("udp://514", {"disabled": "0"}, app="search")]
    res = run_import(dst, run_dir)
    assert splunk.find("inputs", "udp://514", "launcher")["content"]["disabled"] == "0"
    assert any(i["action"] == "same_name_elsewhere" and i["kind"] == "inputs" for i in res.items)


def test_private_copy_with_same_name_is_reported_not_touched(router, dst, splunk, run_dir):
    private = entry(NAME, {"search": "mine", "disabled": "0"}, owner="jimmy", sharing="user")
    splunk.conf["savedsearches"].append(private)
    res = run_import(dst, run_dir)
    assert private["content"] == {"search": "mine", "disabled": "0"}
    assert "owner=jimmy sharing=user（啟用）" in import_report(res, apply=True, overwrite=True)


def test_app_builtin_values_are_never_reset():
    builtin = entry("cisco:asa", {"SHOULD_LINEMERGE": "0"}, removable=False)
    assert leftover_resets({"TRUNCATE": "0"}, builtin, {"SHOULD_LINEMERGE": "1"}) == {}
    assert leftover_resets({"TRUNCATE": "0"}, {**builtin, "acl": {"removable": True}},
                           {"SHOULD_LINEMERGE": "1"}) == {"SHOULD_LINEMERGE": "1"}


# --- 使用者故事：真機 dry-run 發現清單沒有 [default]，10.x 新增的預設值差點被清空 -----------------------
@pytest.mark.parametrize("api, suppress", [("configs", ""), ("properties", ""), ("none", "60s")])
def test_new_10x_defaults_are_never_blanked(router, dst, splunk, run_dir, api, suppress):
    splunk.default_api = api
    res = run_import(dst, run_dir)
    c = splunk.find("savedsearches", NAME)["content"]
    assert {k: c[k] for k in NEW_10X} == NEW_10X
    assert c["action.old_chat"] == "0" and c["action.old_chat.param.header"] == ""  # 舊 token 一律清掉
    assert c["alert.suppress.period"] == suppress
    unknown = [i["kind"] for i in res.items if i["action"] == "defaults_unknown"]
    assert unknown == (["savedsearches", "inputs"] if api == "none" else [])
    assert ("取不到新主機的 [default]" in verify_report(verify(dst, run_dir))) == (api == "none")


def test_same_name_objects_migrated_together_are_not_reported(router, dst, splunk, run_dir):
    """舊主機同時有共用與私人的同名物件，兩個都會搬移，不算衝突。"""
    path = run_dir / "converted" / "savedsearches.json"
    recs = json.loads(path.read_text(encoding="utf-8"))
    write_json(path, [*recs, {**recs[0], "owner": "admin", "sharing": "user"}])
    res = run_import(dst, run_dir, apply=False)
    assert not [i for i in res.items if i["action"] == "same_name_elsewhere"]
    assert f"| savedsearches | search/{NAME} | 預計更新 |" in import_report(res, apply=False, overwrite=True)


# --- 使用者故事：在新主機 UI 存過的 alert 會帶一堆 action.* 欄位，預設值在 alert_actions.conf -------------
@pytest.mark.parametrize("known", [True, False])
def test_action_settings_are_restored_to_valid_values_not_blanked(router, dst, splunk, run_dir, known):
    if known:
        splunk.alert_actions = [entry("email", {"use_tls": "1", "width_sort_columns": "1", "auth_password": "SECRET"}),
                                entry("webhook", {"enable_allowlist": "0"})]
    c = splunk.find("savedsearches", NAME)["content"]
    c.update({"action.email.use_tls": "0", "action.email.width_sort_columns": "1", "action.webhook.enable_allowlist": "0",
              "action.email.cc": "someone@example.com", "action.email.auth_password": "x", "dispatchAs": "user"})
    res = run_import(dst, run_dir)
    c = splunk.find("savedsearches", NAME)["content"]
    assert c["action.email.use_tls"] == ("1" if known else "0")  # 查得到就還原，查不到就保留，都不會是空值
    assert c["action.email.width_sort_columns"] == "1" and c["action.webhook.enable_allowlist"] == "0"
    assert c["action.email.cc"] == "" and c["dispatchAs"] == "owner"
    assert "SECRET" not in json.dumps(c)  # 全域密碼不會被抄進 alert
    reset = next(i["reset"] for i in res.items if i["target"] == f"search/{NAME}")
    assert "action.webhook.enable_allowlist" not in reset
    assert is_clean(verify(dst, run_dir))


def test_monitoring_console_lookup_is_not_migrated(tmp_path):
    from splunk_migration.handlers import lookups
    write_json(tmp_path / "raw" / "lookups.json", [
        {"entry": entry("assets.csv", app="splunk_monitoring_console"), "file": "a", "error": None},
        {"entry": entry("PORT.csv"), "file": "b", "error": None}])
    lookups.transform(tmp_path / "raw", tmp_path / "converted", set())
    data = json.loads((tmp_path / "converted" / "lookups.json").read_text(encoding="utf-8"))
    assert [r["name"] for r in data] == ["PORT.csv"]
