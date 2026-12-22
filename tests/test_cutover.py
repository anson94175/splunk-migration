import pytest

from splunk_migration.cutover import cutover, rollback, toggle_path
from splunk_migration.store import write_json

from .conftest import DST, writes


def r(kind, name, orig_disabled=False, app="search", owner="nobody", sharing="app"):
    return {"kind": kind, "name": name, "app": app, "owner": owner, "sharing": sharing, "perms": {},
            "content": {"disabled": "1"}, "orig_disabled": orig_disabled, "warnings": [], "manual": []}


@pytest.fixture
def run_dir(tmp_path):
    write_json(tmp_path / "converted" / "savedsearches.json", [
        r("savedsearches", "Alert A"),
        r("savedsearches", "Was Off", orig_disabled=True),
    ])
    write_json(tmp_path / "converted" / "inputs.json", [
        r("inputs", "udp://514"),
        r("inputs", "splunktcp://9997", app="launcher"),
        r("inputs", "http://ci_token", app="splunk_httpinput"),
        r("inputs", "monitor:///var/log/ok.log"),
        r("inputs", "monitor:///var/log/unconfirmed.log"),
        r("inputs", "WinEventLog://Security"),
    ])
    (tmp_path / "cutover-confirm.txt").write_text(
        "# header\nsearch\tmonitor:///var/log/ok.log\n# search\tmonitor:///var/log/unconfirmed.log\n", encoding="utf-8"
    )
    return tmp_path


def test_toggle_paths(dst):
    assert toggle_path(dst, r("inputs", "udp://514"), "enable") == "/servicesNS/nobody/search/data/inputs/udp/514/enable"
    assert toggle_path(dst, r("inputs", "splunktcp://:9997"), "enable").endswith("/data/inputs/tcp/cooked/9997/enable")
    assert toggle_path(dst, r("inputs", "http"), "enable").endswith("/data/inputs/http/http/enable")
    assert toggle_path(dst, r("savedsearches", "Alert A", owner="bob", sharing="user"), "disable") == \
        "/servicesNS/bob/search/saved/searches/Alert%20A/disable"
    assert toggle_path(dst, r("inputs", "WinEventLog://Security"), "enable") is None


def test_dry_run_changes_nothing(router, dst, run_dir):
    result = cutover(dst, run_dir, apply=False)
    assert writes(router, DST) == []
    assert not list(run_dir.glob("cutover-*.json"))
    targets = {i["target"] for i in result["enabled"]}
    assert "search/Alert A" in targets
    assert "search/Was Off" not in targets  # 來源原本停用的不啟用


def test_cutover_and_rollback_are_inverse(router, dst, run_dir):
    """cutover 與 --rollback 依紀錄檔互為反向操作；monitor 只啟用已勾選的。"""
    router.post(url__regex=rf"{DST}/servicesNS/.*/(enable|disable)").respond(json={})

    def raw(c):
        return c.request.url.raw_path.decode().split("?")[0]

    result = cutover(dst, run_dir, apply=True)
    enabled = sorted(raw(c) for c in router.calls if c.request.method == "POST" and raw(c).endswith("/enable"))
    assert "/servicesNS/nobody/search/data/inputs/monitor/%2Fvar%2Flog%2Fok.log/enable" in enabled
    assert not any("unconfirmed" in p for p in enabled)
    assert result["manual"] == ["search/WinEventLog://Security"]
    assert len(enabled) == 5  # Alert A、udp、splunktcp、http token、已勾選的 monitor

    back = rollback(dst, run_dir, apply=True)
    disabled = sorted(raw(c) for c in router.calls if raw(c).endswith("/disable"))
    assert [p.replace("/disable", "/enable") for p in disabled] == enabled
    assert back["errors"] == []

    with pytest.raises(RuntimeError):
        rollback(dst, run_dir, apply=True)  # 已經 rollback 過，不會重複執行

    # 再次 cutover 後，rollback 又可以執行，且依照最新那一份紀錄
    import time
    time.sleep(1.1)
    cutover(dst, run_dir, apply=True)
    assert rollback(dst, run_dir, apply=True)["of"].endswith("-enable.json")


def test_rollback_without_record(dst, tmp_path):
    with pytest.raises(FileNotFoundError):
        rollback(dst, tmp_path, apply=True)
