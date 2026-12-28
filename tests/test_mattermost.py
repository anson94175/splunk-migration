"""使用者故事：在開發機用 Mattermost API 查出舊 alert 用的頻道，並自動對上新主機要用的 incoming webhook。"""

import json

import pytest

from splunk_migration import cli
from splunk_migration.action_map import load_action_map
from splunk_migration.channels import dump
from splunk_migration.config import ConfigError
from splunk_migration.mattermost import MattermostClient, MattermostError, resolve
from splunk_migration.transport import UrllibTransport

from .fake_http import FakeRouter, response

MM = "https://mm.example.com"
TOKEN = "PAT-SECRET-123"


def draft(routes):
    return {"_comment": "x", "mattermost": {
        "to": "better_webhook", "route_by": "param.channel",
        "hooks_file": "mattermost-incoming-webhooks/webhooks.json", "routes": routes,
        "params": {"param.url": "{route.url}"}}}


def route(hook="", alerts=("a1",)):
    return {"hook": hook, "_alerts": list(alerts)}


@pytest.fixture
def mm():
    router = FakeRouter()
    router.get(f"{MM}/api/v4/channels/chA").respond(
        json={"id": "chA", "name": "it-fw", "display_name": "IT 防火牆", "type": "O", "team_id": "t1"})
    router.get(f"{MM}/api/v4/channels/chB").respond(
        json={"id": "chB", "name": "netflow", "display_name": "Netflow", "type": "P", "team_id": "t1"})
    router.get(f"{MM}/api/v4/channels/chC").respond(
        json={"id": "chC", "name": "noc", "display_name": "NOC", "type": "O", "team_id": "t1"})
    router.get(f"{MM}/api/v4/channels/gone").respond(404, json={"message": "not found"})
    router.get(f"{MM}/api/v4/teams/t1").respond(json={"id": "t1", "name": "ops", "display_name": "維運"})
    hooks = router.get(f"{MM}/api/v4/hooks/incoming").respond(json=[
        {"id": "h-sec", "channel_id": "chA", "display_name": "Security-Alert (API)", "team_id": "t1"},
        {"id": "h-new", "channel_id": "chB", "display_name": "Netflow-Alert", "team_id": "t1"},
        {"id": "h-c1", "channel_id": "chC", "display_name": "C1", "team_id": "t1"},
        {"id": "h-c2", "channel_id": "chC", "display_name": "C2", "team_id": "t1"},
    ])
    client = MattermostClient(MM, TOKEN, transport=router)
    return router, client, hooks


LOCAL = {"h-sec": "Security-Alert", "h-c1": "C1"}


def test_hooks_filled_per_channel_and_result_loads(mm, tmp_path):
    router, client, _ = mm
    out, md = resolve(draft({"chA": route(), "chB": route(alerts=("a2", "a3"))}), client, LOCAL)
    r = out["mattermost"]["routes"]
    assert r["chA"]["hook"] == "Security-Alert"  # 名稱以本機 webhooks.json 為準
    assert r["chA"]["_channel"] == "維運 / IT 防火牆 (it-fw)"
    assert r["chB"]["hook"] == "Netflow-Alert"  # 本機沒有 → 用 API 的 display_name
    assert "webhooks.json 沒有這個 hook" in md and "| `chB` | 維運 / Netflow (netflow) | 2 |" in md
    assert sum(1 for c in router.calls if "/teams/" in c.request.url.path) == 1  # team 只查一次

    (tmp_path / "mattermost-incoming-webhooks").mkdir()
    (tmp_path / "mattermost-incoming-webhooks" / "webhooks.json").write_text(json.dumps({
        "_base": f"{MM}/hooks/", "webhooks": [{"name": "Security-Alert", "id": "h-sec"},
                                               {"name": "Netflow-Alert", "id": "h-new"}]}), encoding="utf-8")
    (tmp_path / "action-map.json").write_text(dump(out), encoding="utf-8")
    assert load_action_map(tmp_path / "action-map.json")["mattermost"]["routes"]["chA"]["url"] == f"{MM}/hooks/h-sec"


def test_no_hook_multiple_hooks_missing_channel_and_existing_hook(mm):
    _, client, hooks = mm
    hooks.respond(json=[{"id": "h-c1", "channel_id": "chC", "display_name": "C1"},
                        {"id": "h-c2", "channel_id": "chC", "display_name": "C2"}])
    routes = {"chA": route(), "chC": route(), "gone": route(), "chB": route(hook="Manual"), "*": {"hook": "x"}}
    out, md = resolve(draft(routes), client, {"h-sec": "Security-Alert"})  # C1、C2 都不在本機清單
    r = out["mattermost"]["routes"]
    assert r["chA"]["hook"] == "" and "還沒有 incoming webhook" in md
    assert r["chC"]["hook"] == "" and r["chC"]["_candidates"] == ["C1", "C2"]
    assert r["gone"]["_channel"] == "（找不到）"
    assert r["chB"]["hook"] == "Manual" and "已填，未變更" in md
    assert r["*"] == {"hook": "x"}


def test_without_manage_webhooks_only_names_are_filled(mm):
    _, client, hooks = mm
    hooks.respond(403, json={"message": "forbidden"})
    out, md = resolve(draft({"chA": route()}), client, LOCAL)
    assert out["mattermost"]["routes"]["chA"]["hook"] == ""
    assert out["mattermost"]["routes"]["chA"]["_channel"].endswith("(it-fw)")
    assert "manage_webhooks" in md


def test_revoked_token_stops_with_clear_error(mm):
    router, client, _ = mm
    router.routes.clear()
    router.get(url__regex=r".*").respond(401, json={"message": "invalid token"})
    with pytest.raises(MattermostError, match="token 無效或已撤銷"):
        resolve(draft({"chA": route()}), client, LOCAL)


def test_only_get_with_bearer_and_no_secrets_in_output(mm):
    router, client, _ = mm
    out, md = resolve(draft({"chA": route(), "chB": route()}), client, LOCAL)
    assert {c.request.method for c in router.calls} == {"GET"}
    assert all(c.request.headers["Authorization"] == f"Bearer {TOKEN}" for c in router.calls)
    text = md + dump(out)
    assert TOKEN not in text and "/hooks/" not in text
    assert not any(hasattr(client, m) for m in ("post", "put", "delete"))


def test_hooks_are_paged():
    router = FakeRouter()
    page0 = [{"id": f"h{i}", "channel_id": f"c{i}", "display_name": f"H{i}"} for i in range(200)]
    router.get(f"{MM}/api/v4/hooks/incoming").mock([response(json=page0), response(json=[
        {"id": "last", "channel_id": "chA", "display_name": "Last"}])])
    router.get(f"{MM}/api/v4/channels/chA").respond(json={"name": "a", "display_name": "A"})
    out, _ = resolve(draft({"chA": route()}), MattermostClient(MM, TOKEN, transport=router))
    assert out["mattermost"]["routes"]["chA"]["hook"] == "Last"


def test_proxy_only_for_mattermost():
    assert UrllibTransport(True, proxy="http://10.0.0.1:8080").proxies == {
        "http": "http://10.0.0.1:8080", "https": "http://10.0.0.1:8080"}
    assert UrllibTransport(True).proxies == {}  # Splunk 預設不走 proxy
    with pytest.raises(ConfigError):
        MattermostClient("", "")


def test_mm_resolve_cli_needs_no_splunk_settings(mm, tmp_path, monkeypatch):
    router, _, _ = mm
    monkeypatch.setattr("splunk_migration.mattermost.UrllibTransport", lambda *a, **k: router)
    for k in ("SRC_URL", "DST_URL", "SRC_PASSWORD", "DST_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    env = tmp_path / ".env"
    env.write_text(f"MM_URL={MM}\nMM_TOKEN={TOKEN}\nMM_PROXY=http://proxy:8080\n", encoding="utf-8")
    d = tmp_path / "action-map.draft-1.json"
    d.write_text(dump(draft({"chA": route()})), encoding="utf-8")
    for k in ("MM_URL", "MM_TOKEN", "MM_PROXY"):  # setenv 再 delenv：測試結束後還原 .env 載入的值
        monkeypatch.setenv(k, "")
        monkeypatch.delenv(k)

    assert cli.main(["--env", str(env), "mm-resolve", "--draft", str(d), "--hooks", str(tmp_path / "none.json")]) == 0
    resolved = next(tmp_path.glob("action-map.resolved-*.json"))
    assert json.loads(resolved.read_text(encoding="utf-8-sig"))["mattermost"]["routes"]["chA"]["hook"]
    assert next(tmp_path.glob("mm-channels-*.md"))


def test_token_pasted_with_bearer_prefix_is_accepted(mm):
    router, _, _ = mm
    client = MattermostClient(MM, f"  Bearer {TOKEN} ", transport=router)
    client.get_json("/channels/chA")
    assert router.calls.last.request.headers["Authorization"] == f"Bearer {TOKEN}"


def test_hook_missing_from_local_list_is_ignored_when_choosing(mm):
    _, client, hooks = mm
    hooks.respond(json=[{"id": "h-test", "channel_id": "chA", "display_name": "Jimmy"},
                        {"id": "h-sec", "channel_id": "chA", "display_name": "security-alert"}])
    out, _ = resolve(draft({"chA": route()}), client, {"h-sec": "security-alert"})
    assert out["mattermost"]["routes"]["chA"]["hook"] == "security-alert"
    assert "_candidates" not in out["mattermost"]["routes"]["chA"]
