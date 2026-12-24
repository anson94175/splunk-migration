"""使用者故事：新舊主機都有同名 alert，想知道兩邊設定差在哪裡，而且不外洩 webhook URL。"""

from urllib.parse import quote

from splunk_migration.alert_diff import fetch, render

from .conftest import DST, SRC, entry, feed

NAME = "當日log量百分比已超過80%"
OLD_HOOK = "https://mm.example.com/hooks/OLD-SECRET"


def path(base):
    return f"{base}/servicesNS/-/-/saved/searches/{quote(NAME, safe='')}"


def test_diff_lists_only_changed_keys_and_masks_urls(router, src, dst):
    common = {"search": "index=_internal | stats count", "cron_schedule": "*/5 * * * *"}
    router.get(path(SRC)).respond(json=feed([entry(NAME, {
        **common, "alert.track": "1", "action.mattermost": "1", "action.mattermost.param.url": OLD_HOOK, "action.mattermost.param.header": "Bearer TOPSECRET99",
        "eai:acl": {"x": 1}})]))
    router.get(path(DST)).respond(json=feed([entry(NAME, {
        **common, "alert.track": "0", "action.better_webhook": "1",
        "action.better_webhook.param.url": "https://mm.example.com/hooks/NEW-SECRET"}, app="search")]))

    md = render(NAME, fetch(src, NAME), fetch(dst, NAME))
    assert "| alert.track | 1 | 0 |" in md
    assert "| action.mattermost | 1 | （沒有） |" in md
    assert "| action.better_webhook | （沒有） | 1 |" in md
    assert "cron_schedule" not in md and "eai:acl" not in md
    assert "SECRET" not in md and "mm.example.com" in md
    assert "| action.mattermost.param.header | （18 字元） | （沒有） |" in md
    assert "相同的設定 2 項，不同 6 項" in md
    assert all(c.request.method == "GET" for c in router.calls if "/auth/login" not in c.request.url.path)


def test_missing_on_one_side(router, src, dst):
    router.get(path(SRC)).respond(json=feed([entry(NAME, {"search": "x"})]))
    router.get(path(DST)).respond(404, json={"messages": [{"type": "ERROR", "text": "not found"}]})
    md = render(NAME, fetch(src, NAME), fetch(dst, NAME))
    assert "舊主機：找到 1 筆" in md and "新主機：找不到" in md
