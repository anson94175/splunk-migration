"""依實際環境決定的規則：mattermost → Better Webhook、帳號 / LDAP 不搬、擁有者 fallback、app 盤點、syslog。"""

import json
from pathlib import Path

import pytest

from splunk_migration.action_map import apply_action_map, load_action_map
from splunk_migration.apps import inventory, mask, render
from splunk_migration.catalog import KIND_BY_NAME
from splunk_migration.config import ConfigError, Endpoint, Settings, parse_skip_steps
from splunk_migration.importer import import_all, import_kind
from splunk_migration.report import import_report, transform_report
from splunk_migration.results import Results
from splunk_migration.store import write_json
from splunk_migration.transform import transform_entries

from .conftest import DST, SRC, entry, feed, writes
from .fake_http import response

K = KIND_BY_NAME
HOOK = "https://mm.example.com/hooks/SECRET-TOKEN-123"
AMAP = {"mattermost": {"to": "better_webhook",
                       "params": {"param.url": "{param.webhook_url}",
                                  "param.body_format": '{"text": {param.message|json}}'}}}


def alert(content):
    base = {"search": "index=net", "actions": "mattermost,slack", "action.slack": "1",
            "action.mattermost": "1", "action.mattermost.param.webhook_url": HOOK,
            "action.mattermost.param.message": 'Port "Gi1/0/1" down'}
    base.update(content)
    return entry("a1", base)


# --- 使用者故事：24 個 mattermost alert 搬到新主機後，自動改成 Better Webhook 發送 -------------
def test_mattermost_rewritten_to_better_webhook():
    recs, _ = transform_entries(K["savedsearches"], [alert({})], None, set(), AMAP)
    c = recs[0]["content"]
    assert not any(k.startswith("action.mattermost") for k in c)
    assert c["action.better_webhook"] == "1"
    assert c["action.better_webhook.param.url"] == HOOK
    assert json.loads(c["action.better_webhook.param.body_format"]) == {"text": 'Port "Gi1/0/1" down'}
    assert c["actions"] == "better_webhook,slack"
    assert c["action.slack"] == "1"  # 其他 action 不受影響
    warnings = " ".join(recs[0]["warnings"])
    assert "已改寫為 `better_webhook`" in warnings
    assert "`better_webhook`，新主機必須先安裝" not in warnings  # 對照檔指定的目標視為已安裝
    assert "`slack`，新主機必須先安裝" in warnings


def test_missing_param_keeps_original_and_flags_manual():
    a = alert({})
    del a["content"]["action.mattermost.param.message"]
    recs, _ = transform_entries(K["savedsearches"], [a], None, set(), AMAP)
    c = recs[0]["content"]
    assert c["action.mattermost"] == "1" and "action.better_webhook" not in c
    assert "param.message" in recs[0]["manual"][0]


def test_without_map_nothing_changes_and_disabled_action_leaks_nothing():
    plain, _ = transform_entries(K["savedsearches"], [alert({})], None, set())
    assert plain[0]["content"]["action.mattermost"] == "1"
    off, _ = transform_entries(K["savedsearches"], [alert({"action.mattermost": "0"})], None, set(), AMAP)
    c = off[0]["content"]
    assert "action.better_webhook" not in c
    assert HOOK not in json.dumps(c) and not any(k.startswith("action.mattermost") for k in c)
    assert c["actions"] == "slack"


# --- 使用者故事：新主機一律用 slack；slack_webhook_alert 轉成 slack，舊主機原有的 slack 不搬移 -----------
SLACK_MAP = {"slack_webhook_alert": {"to": "slack", "params": {"param.message": "{param.message}"}},  # 順序不影響結果
             **AMAP, "slack": {"drop": True, "keep_alerts": ["F5-HA-Failover"]}}
OLD_SLACK = {"action.slack": "1", "action.slack.param.channel": "#old", "action.slack.param.message": "old slack"}
SWA = {"action.slack_webhook_alert": "1", "action.slack_webhook_alert.param.slack_webhook_name": "noc",
       "action.slack_webhook_alert.param.message": "from swa"}


def convert(name, content):
    recs, _ = transform_entries(K["savedsearches"], [entry(name, {"search": "x", **content})], None, set(), SLACK_MAP)
    return recs[0]


def test_slack_webhook_alert_becomes_slack_without_old_slack_settings():
    a = alert({**OLD_SLACK, **SWA, "actions": "mattermost,slack,slack_webhook_alert"})
    c = convert("a1", a["content"])["content"]
    assert {k: v for k, v in c.items() if "slack" in k} == {"action.slack": "1", "action.slack.param.message": "from swa"}
    assert c["action.better_webhook"] == "1" and set(c["actions"].split(",")) == {"better_webhook", "slack"}


def test_original_slack_is_not_migrated_but_mattermost_still_notifies():
    a = alert({**OLD_SLACK, "actions": "mattermost,slack"})
    rec = convert("a2", a["content"])
    assert not any(k.startswith("action.slack") for k in rec["content"])
    assert rec["content"]["actions"] == "better_webhook" and rec["manual"] == []


def test_excepted_alert_keeps_slack_and_silent_alert_is_flagged():
    kept = convert("F5-HA-Failover", {**OLD_SLACK, "actions": "slack"})
    assert {k: kept["content"][k] for k in OLD_SLACK} == OLD_SLACK and kept["manual"] == []
    silent = convert("other", {**OLD_SLACK, "action.summary_index": "1"})
    assert "沒有任何通知" in silent["manual"][0]
    assert convert("mailed", {**OLD_SLACK, "action.email": "1"})["manual"] == []


@pytest.mark.parametrize("spec", [{"drop": True, "to": "slack"}, {"drop": True, "keep_alerts": "F5"}])
def test_bad_drop_rule_is_rejected(tmp_path, spec):
    p = tmp_path / "action-map.json"
    p.write_text(json.dumps({"slack": spec}), encoding="utf-8")
    with pytest.raises(ConfigError, match="drop"):
        load_action_map(p)


def test_report_counts_rewritten_and_unrewritten_alerts(tmp_path):
    amap = routed_map(tmp_path, {"chA": {"hook": "Security-Alert"}})
    recs, _ = transform_entries(K["savedsearches"], [mm_alert("a1", "chA"), mm_alert("a2", "chA"), mm_alert("a3", "chZ")],
                                None, set(), amap)
    write_json(tmp_path / "converted" / "savedsearches.json", recs)
    md = transform_report(tmp_path)
    assert "已改寫 2 個、不搬移 0 個、未改寫 1 個" in md
    assert "| mattermost | better_webhook | Security-Alert | 2 |" in md and "**未改寫**：search/a3" in md
    assert "OLD-TOKEN" not in md


def test_fixed_value_template_for_globally_configured_url():
    rec = {"content": {"action.mattermost": "1"}, "warnings": [], "manual": []}
    apply_action_map(rec, {"mattermost": {"to": "better_webhook", "params": {"param.url": "https://new/hook"}}})
    assert rec["content"] == {"action.better_webhook": "1", "action.better_webhook.param.url": "https://new/hook"}


def test_load_action_map(tmp_path):
    assert load_action_map(tmp_path / "none.json") is None
    p = tmp_path / "m.json"
    p.write_text(json.dumps({"_comment": "x", **AMAP}), encoding="utf-8-sig")
    assert load_action_map(p) == AMAP
    p.write_text('{"mattermost": {"params": {}}}', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_action_map(p)


def write_hooks(folder: Path, names=("Security-Alert", "Netflow-Alert")) -> None:
    (folder / "mattermost-incoming-webhooks").mkdir(parents=True, exist_ok=True)
    hooks = {"_base": "https://mm.example.com/hooks/",
             "webhooks": [{"name": n, "id": f"id-{n.lower()}"} for n in names]}
    (folder / "mattermost-incoming-webhooks" / "webhooks.json").write_text(json.dumps(hooks), encoding="utf-8")


def test_example_action_map_is_valid(tmp_path):
    example = Path(__file__).resolve().parents[1] / "action-map.example.json"
    (tmp_path / "action-map.json").write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
    write_hooks(tmp_path)
    amap = load_action_map(tmp_path / "action-map.json")
    assert amap["mattermost"]["routes"]["CHANNEL_ID_A"]["url"] == "https://mm.example.com/hooks/id-security-alert"


# --- 使用者故事：舊 alert 送往不同 Mattermost 頻道，新主機每個頻道用各自的 incoming webhook -------------
def mm_alert(name, channel):
    return entry(name, {"search": "index=net", "actions": "email,mattermost", "action.email": "1",
                        "action.mattermost": "1", "action.mattermost.param.channel": channel,
                        "action.mattermost.param.url": "https://mm.example.com/api/v4/posts",
                        "action.mattermost.param.header": "Bearer OLD-TOKEN",
                        "action.mattermost.param.message": ":warning: **$name$**\n$result.x$%"})


def routed_map(tmp_path, routes):
    from splunk_migration.channels import BODY_TEMPLATE
    write_hooks(tmp_path)
    p = tmp_path / "action-map.json"
    p.write_text(json.dumps({"mattermost": {
        "to": "better_webhook", "route_by": "param.channel",
        "hooks_file": "mattermost-incoming-webhooks/webhooks.json", "routes": routes,
        "params": {"param.url": "{route.url}", "param.body_format": BODY_TEMPLATE, "param.flatten_mv": "0"}}}),
        encoding="utf-8")
    return load_action_map(p)


def test_each_channel_gets_its_own_webhook(tmp_path):
    amap = routed_map(tmp_path, {"chA": {"hook": "security-alert", "_alerts": ["a1"]},
                                 "chB": {"url": "https://mm.example.com/hooks/direct"}})
    recs, _ = transform_entries(K["savedsearches"], [mm_alert("a1", "chA"), mm_alert("a2", "chB")],
                                None, set(), amap)
    a1, a2 = (r["content"] for r in recs)
    assert a1["action.better_webhook.param.url"] == "https://mm.example.com/hooks/id-security-alert"
    assert a2["action.better_webhook.param.url"] == "https://mm.example.com/hooks/direct"
    body = json.loads(a1["action.better_webhook.param.body_format"])
    assert body["username"] == "Splunk Alert" and body["icon_url"].startswith("https://")
    assert body["text"] == ":warning: **$name$**\n$result.x$%"  # 換行經 JSON 跳脫後原樣還原
    assert a1["action.better_webhook.param.flatten_mv"] == "0"
    assert not any(k.startswith("action.mattermost") for k in a1)  # 舊 token 不會帶到新主機
    assert a1["actions"] == "email,better_webhook" and a1["action.email"] == "1"
    warning = " ".join(recs[0]["warnings"])
    assert "param.channel = `chA` → security-alert" in warning and "hooks/" not in warning


def test_unrouted_channel_kept_for_manual_unless_default(tmp_path):
    amap = routed_map(tmp_path, {"chA": {"hook": "Security-Alert"}})
    recs, _ = transform_entries(K["savedsearches"], [mm_alert("a3", "chZ")], None, set(), amap)
    assert recs[0]["content"]["action.mattermost"] == "1" and "action.better_webhook" not in recs[0]["content"]
    assert "`chZ` 沒有對照的路由" in recs[0]["manual"][0]

    amap = routed_map(tmp_path, {"chA": {"hook": "Security-Alert"}, "*": {"hook": "Netflow-Alert"}})
    recs, _ = transform_entries(K["savedsearches"], [mm_alert("a3", "chZ")], None, set(), amap)
    assert recs[0]["content"]["action.better_webhook.param.url"].endswith("id-netflow-alert")


@pytest.mark.parametrize("routes, extra, message", [
    ({"chA": {"hook": "No-Such-Hook"}}, {}, "不在 webhook 清單裡"),
    ({"chA": {"hook": ""}}, {}, "還沒填 hook 名稱"),
    ({"chA": {"hook": "Security-Alert"}}, {"hooks_file": None}, "需要設定 hooks_file"),
    ({"chA": {"hook": "Security-Alert"}}, {"route_by": None}, "route_by"),
])
def test_bad_routes_rejected(tmp_path, routes, extra, message):
    write_hooks(tmp_path)
    spec = {"to": "better_webhook", "route_by": "param.channel",
            "hooks_file": "mattermost-incoming-webhooks/webhooks.json", "routes": routes, "params": {}}
    spec.update({k: v for k, v in extra.items() if v is not None})
    for k in [k for k, v in extra.items() if v is None]:
        del spec[k]
    p = tmp_path / "action-map.json"
    p.write_text(json.dumps({"mattermost": spec}), encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        load_action_map(p)


def test_channels_lists_alerts_per_channel_and_drafts_map(router, src, tmp_path):
    from splunk_migration.channels import collect, draft_action_map, dump, render
    router.get(f"{SRC}/servicesNS/-/-/configs/conf-savedsearches").respond(json=feed([
        mm_alert("a1", "chA"), mm_alert("a2", "chA"), mm_alert("a3", "chB"),
        entry("no-mm", {"action.mattermost": "0", "action.mattermost.param.channel": "chC"}),
        entry("builtin", {"action.mattermost": "1"}, removable=False)]))

    groups = collect(src)
    assert {k: [a["name"] for a in v] for k, v in groups.items()} == {"chA": ["a1", "a2"], "chB": ["a3"]}
    md = render(groups, "mattermost", "param.channel")
    assert "3 個自訂 alert" in md and "## `chA`（2 個 alert）" in md
    assert "OLD-TOKEN" not in md and "api/v4" not in md
    assert all(c.request.method == "GET" for c in router.calls if "/auth/login" not in c.request.url.path)

    draft = draft_action_map(groups, "mattermost", "param.channel")
    assert draft["mattermost"]["routes"]["chA"] == {"hook": "", "_alerts": ["a1", "a2"]}
    p = tmp_path / "action-map.json"
    p.write_text(dump(draft), encoding="utf-8")
    write_hooks(tmp_path)
    with pytest.raises(ConfigError, match="還沒填 hook"):  # 草稿沒填完不能用
        load_action_map(p)
    for r in draft["mattermost"]["routes"].values():
        r["hook"] = "Security-Alert"
    p.write_text(dump(draft), encoding="utf-8")
    assert load_action_map(p)["mattermost"]["routes"]["chB"]["url"].endswith("id-security-alert")


# --- 使用者故事：私人物件的擁有者在新主機沒有帳號，物件仍要搬過去，改由 nobody 擁有 -------------
VIEWS = f"{DST}/servicesNS/-/-/data/ui/views"


def view_rec(owner):
    return {"kind": "views", "name": "mine", "app": "search", "owner": owner, "sharing": "user",
            "perms": {}, "content": {"eai:data": "x"}, "orig_disabled": False, "warnings": [], "manual": []}


def test_missing_owner_falls_back_to_nobody(router, dst):
    router.get(VIEWS).respond(json=feed([]))
    router.get(f"{DST}/servicesNS/nobody/search/data/ui/views/_new").respond(404)
    create = router.post(f"{DST}/servicesNS/nobody/search/data/ui/views").respond(json={})
    acl = router.post(f"{DST}/servicesNS/nobody/search/data/ui/views/mine/acl").respond(json={})
    res = Results()
    import_kind(dst, K["views"], [view_rec("ghost")], res, apply=True, overwrite=False,
                apps={"search"}, users_on_target={"admin"})
    assert create.called
    sent = acl.calls.last.request.content.decode()
    assert "owner=nobody" in sent and "sharing=app" in sent
    assert [i["action"] for i in res.items] == ["owner_remapped", "created"]
    assert "ghost" in import_report(res, apply=True, overwrite=False)


def test_existing_owner_is_kept(router, dst):
    router.get(VIEWS).respond(json=feed([]))
    router.get(f"{DST}/servicesNS/nobody/search/data/ui/views/_new").respond(404)
    create = router.post(f"{DST}/servicesNS/alice/search/data/ui/views").respond(json={})
    router.post(f"{DST}/servicesNS/alice/search/data/ui/views/mine/acl").respond(json={})
    res = Results()
    import_kind(dst, K["views"], [view_rec("alice")], res, apply=True, overwrite=False,
                apps={"search"}, users_on_target={"alice"})
    assert create.called and [i["action"] for i in res.items] == ["created"]


# --- 使用者故事：本機帳號與 LDAP 設定由人工處理，工具完全不碰 -------------------------------------
def settings(tmp_path, skip):
    ep = Endpoint("https://x:8089", "a", "b", True)
    return Settings(ep, ep, "8.0.2", "10.6.2.5", 100000, 500, tmp_path, skip_steps=frozenset(skip))


def test_skip_steps_never_touches_users_or_auth(router, dst, tmp_path):
    conv = tmp_path / "converted"
    write_json(conv / "users.json", [{"name": "bob", "content": {"roles": ["user"]}}])
    write_json(conv / "auth.json", {"auth_type": "LDAP", "strategies": [{"name": "Local-LDAP_Auth", "content": {}}]})
    router.route(host="dst.example").mock(side_effect=lambda req: response(200, json=feed([])))

    for apply in (False, True):
        res = import_all(dst, tmp_path, settings(tmp_path, {"users", "auth"}), apply=apply,
                         overwrite=False, reset_passwords=False, log=lambda _: None)
        assert {i["kind"]: i["action"] for i in res.items} == {"auth": "skipped_by_setting",
                                                                "users": "skipped_by_setting"}
    assert writes(router, DST) == []
    touched = {c.request.url.path for c in router.calls}
    assert not any("providers/LDAP" in p or "conf-authentication" in p for p in touched)


def test_transform_report_hides_ldap_items_when_skipped(tmp_path):
    conv = tmp_path / "converted"
    write_json(conv / "auth.json", {"auth_type": "LDAP", "strategies": [{"name": "Local-LDAP_Auth"}]})
    write_json(conv / "users_external.json", [{"name": "x"}])
    assert "LDAP bind 密碼" in transform_report(tmp_path)
    md = transform_report(tmp_path, frozenset({"users", "auth"}))
    assert "LDAP bind 密碼" not in md and "LDAP/SAML 帳號" not in md
    assert md.count("依 SKIP_STEPS 設定不搬移") == 2


def test_parse_skip_steps():
    assert parse_skip_steps(" Users, auth ") == {"users", "auth"}
    assert parse_skip_steps("") == frozenset()
    with pytest.raises(ConfigError):
        parse_skip_steps("users,lookups")


# --- 使用者故事：把新主機已裝的 app / alert action 交給我比對，而且不外洩 webhook token -------------
def test_apps_inventory_masks_values(router, src, dst):
    router.get(f"{SRC}/services/apps/local").respond(json=feed([
        entry("splunk_mattermost_alert", {"label": "Mattermost", "version": "1.2.0"}),
        entry("slack_alerts", {"label": "Slack", "version": "2.2.0"}), entry("search")]))
    router.get(f"{DST}/services/apps/local").respond(json=feed([
        entry("slack_alerts", {"label": "Slack", "version": "2.3.0"}),
        entry("better_webhooks", {"label": "Better Webhooks", "version": "1.1.8"})]))
    router.get(f"{SRC}/services/alerts/alert_actions").respond(json=feed([
        entry("mattermost", {"label": "Mattermost", "param.webhook_url": HOOK}, app="splunk_mattermost_alert"),
        entry("email", {"param.to": "x"})]))
    router.get(f"{DST}/services/alerts/alert_actions").respond(json=feed([
        entry("better_webhook", {"label": "Better Webhook", "param.url": "", "param.body_format": "{}"},
              app="better_webhooks")]))
    router.get(f"{SRC}/servicesNS/-/-/configs/conf-savedsearches").respond(json=feed([
        alert({}), entry("builtin", {"action.mattermost": "1"}, removable=False)]))

    inv = inventory(src, dst)
    md = render(inv)
    assert inv["used"]["mattermost"]["alerts"] == 1 and "builtin" not in md
    assert "| splunk_mattermost_alert | Mattermost | 1.2.0 |  | 只在舊主機 |" in md
    assert "| slack_alerts | Slack | 2.2.0 | 2.3.0 | 版本不同 |" in md
    assert "| mattermost | 1 | **沒有** |" in md
    assert "param.body_format, param.url" in md
    assert "param.webhook_url" in md and "SECRET-TOKEN" not in md and "mm.example.com" in md
    assert "| search |" not in md
    assert all(c.request.method == "GET" for c in router.calls if "/auth/login" not in c.request.url.path)


def test_mask():
    assert mask(HOOK) == f"https://mm.example.com/…（{len(HOOK)} 字元）"
    assert mask("secret") == "（6 字元）" and mask("") == "（空）"


# --- 使用者故事：設備逐台改指向新 IP 時，確認哪些已經送到新主機 ----------------------------------
def test_target_syslog_inventory_only_writes_syslog_csv(router, dst, tmp_path):
    from splunk_migration.cli import _collect_sources

    search = router.post(f"{DST}/servicesNS/nobody/search/search/v2/jobs/export").respond(
        text='{"preview":false,"result":{"source":"udp:514","host":"10.2.0.1","events":"9"}}\n')
    _collect_sources(dst, 1, tmp_path, suffix="-target-t", syslog_only=True)
    assert "tstats" in search.calls.last.request.content.decode()
    assert [p.name for p in tmp_path.iterdir()] == ["syslog_sources-target-t.csv"]
