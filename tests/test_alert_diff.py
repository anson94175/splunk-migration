"""使用者故事：新舊主機都有同名 alert，想知道兩邊設定差在哪裡；不能比錯物件，也不能外洩 webhook URL / 權杖。"""

from splunk_migration.alert_diff import list_all, render

from .conftest import DST, SRC, entry, feed

NAME = "當日log量百分比已超過80%"
OLD_HOOK = "https://mm.example.com/hooks/OLD-SECRET"
COMMON = {"search": "index=_internal | stats count", "cron_schedule": "*/5 * * * *"}


def mock(router, src_entries, dst_entries):
    router.get(f"{SRC}/servicesNS/-/-/saved/searches").respond(json=feed(src_entries))
    router.get(f"{DST}/servicesNS/-/-/saved/searches").respond(json=feed(dst_entries))


def test_diff_lists_only_changed_keys_and_masks_secrets(router, src, dst):
    mock(router,
         [entry(NAME, {**COMMON, "alert.track": "1", "action.mattermost": "1", "action.mattermost.param.url": OLD_HOOK,
                       "action.mattermost.param.header": "Bearer TOPSECRET99", "eai:acl": {"x": 1}})],
         [entry(NAME, {**COMMON, "alert.track": "0", "action.better_webhook": "1",
                       "action.better_webhook.param.url": "https://mm.example.com/hooks/NEW-SECRET"})])
    md, n = render(NAME, list_all(src), list_all(dst))
    assert n == 6 and "相同的設定 2 項，不同 6 項" in md
    assert "| alert.track | 1 | 0 |" in md
    assert "| action.mattermost | 1 | （沒有） |" in md
    assert "| action.better_webhook | （沒有） | 1 |" in md
    assert "| action.mattermost.param.header | （18 字元） | （沒有） |" in md
    assert "| cron_schedule |" not in md and "eai:acl" not in md
    assert "SECRET" not in md and "mm.example.com" in md
    assert all(c.request.method == "GET" for c in router.calls if "/auth/login" not in c.request.url.path)


def test_similar_names_listed_and_exact_one_compared(router, src, dst):
    """新主機有「複製test」與名稱幾乎一樣的物件時，列出全部候選，只比對名稱完全相同的那筆。"""
    mock(router,
         [entry(NAME, {**COMMON, "alert.track": "1"})],
         [entry(NAME + " 複製test", {**COMMON, "alert.track": "0"}, owner="jimmy"),
          entry(NAME, {**COMMON, "alert.track": "1"}, owner="nobody"),
          entry("無關的 alert", COMMON)])
    md, n = render(NAME, list_all(src), list_all(dst))
    assert n == 0 and "| - | 完全相同 | |" in md
    assert "複製test" in md and "無關的 alert" not in md
    assert "新主機名稱相似的 alert（2）" in md


def test_ambiguous_match_asks_for_owner_then_resolves(router, src, dst):
    mock(router,
         [entry(NAME, COMMON)],
         [entry(NAME, {**COMMON, "alert.track": "0"}, owner="jimmy", sharing="user"),
          entry(NAME, {**COMMON, "alert.track": "1"}, owner="nobody")])
    src_all, dst_all = list_all(src), list_all(dst)
    md, n = render(NAME, src_all, dst_all)
    assert n is None and "新主機符合 2 筆" in md
    md, n = render(NAME, src_all, dst_all, dst_owner="nobody")
    assert n == 1 and "owner=nobody" in md


def test_dst_name_with_fullwidth_or_trailing_space(router, src, dst):
    """新主機的名稱只差全形 % 或結尾空白時，候選清單看得出來，並可用 --dst-name 指定。"""
    other = "當日log量百分比已超過80％ "
    mock(router, [entry(NAME, COMMON)], [entry(other, COMMON)])
    src_all, dst_all = list_all(src), list_all(dst)
    md, n = render(NAME, src_all, dst_all)
    assert n is None and '"當日log量百分比已超過80％ "' in md
    md, n = render(NAME, src_all, dst_all, dst_name=other)
    assert n == 0
