"""命令列入口：python splunk_migrate.py <指令>（或 uv run splunk-migrate <指令>）"""

from __future__ import annotations

import argparse
import sys
import urllib.error
from pathlib import Path

from . import __version__
from .client import SplunkClient, SplunkError
from .config import ConfigError, Settings, load_env_file, load_settings
from .store import new_run_dir, resolve_run, timestamp, write_json, write_text_bom


def _src(settings: Settings) -> SplunkClient:
    e = settings.src
    return SplunkClient(e.url, e.username, e.password, verify=e.verify, check_hostname=e.check_hostname,
                        read_only=True, label="來源（舊主機）")


def _dst(settings: Settings) -> SplunkClient:
    e = settings.dst
    return SplunkClient(e.url, e.username, e.password, verify=e.verify, check_hostname=e.check_hostname,
                        read_only=False, label="目標（新主機）")


def _tls_desc(e) -> str:
    if e.verify is False:
        return "TLS 不驗證"
    ca = f"CA={e.verify}" if isinstance(e.verify, str) else "CA=Windows 憑證存放區"
    return f"TLS 驗證（{ca}，{'比對主機名稱' if e.check_hostname else '不比對主機名稱'}）"


def _connect(client: SplunkClient) -> SplunkClient:
    client.login()
    return client


# ---------------------------------------------------------------------------
def cmd_check(settings: Settings, args: argparse.Namespace) -> int:
    ok = True
    for label, factory, expected, endpoint in (
        ("來源（舊主機）", _src, settings.expected_src_version, settings.src),
        ("目標（新主機）", _dst, settings.expected_dst_version, settings.dst),
    ):
        try:
            with factory(settings) as c:
                c.login()
                ctx = c.get_json("/services/authentication/current-context")["entry"][0]["content"]
                caps = set(ctx.get("capabilities") or [])
                ver_ok = c.version == expected
                admin_ok = "admin_all_objects" in caps
                print(f"[{'OK' if ver_ok and admin_ok else '!!'}] {label} {c.base_url}")
                print(f"     server={c.server_name} version={c.version}（預期 {expected}）"
                      f"{'' if ver_ok else '  ← 版本不符'}")
                print(f"     user={ctx.get('username')} admin_all_objects={'有' if admin_ok else '沒有  ← 權限不足'}")
                print(f"     {_tls_desc(endpoint)}")
                ok = ok and admin_ok
                if not ver_ok:
                    print("     （版本不符只是警告，確認無誤可繼續）")
        except (SplunkError, urllib.error.URLError, OSError) as e:
            print(f"[!!] {label} 連線或登入失敗：{e}")
            print(f"     {_tls_desc(endpoint)}")
            if "CERTIFICATE_VERIFY_FAILED" in str(e):
                print("     → 憑證驗證失敗：請設定 DST_CA_BUNDLE（新主機的 $SPLUNK_HOME/etc/auth/cacert.pem）；"
                      "若憑證沒有包含連線用的 IP / 主機名稱，再加上 DST_TLS_CHECK_HOSTNAME=false")
            ok = False
    return 0 if ok else 1


def _collect_sources(client: SplunkClient, hours: int, out_dir: Path, suffix: str = "",
                     *, syslog_only: bool = False) -> None:
    """forwarder 與 syslog（udp:/tcp:）來源清單，各寫一份 CSV。"""
    from .sources import collect, collect_syslog, write_csv, write_syslog_csv

    jobs = [
        ("forwarder（splunktcp）", collect, write_csv, "sources"),
        ("syslog 等網路 input（udp:/tcp:）", collect_syslog, write_syslog_csv, "syslog_sources"),
    ]
    for title, fn, writer, name in jobs[1:] if syslog_only else jobs:
        try:
            rows = fn(client, hours)
            path = out_dir / f"{name}{suffix}.csv"
            writer(path, rows)
            print(f"  {title} 來源：{len(rows)} 筆 → {path}")
        except SplunkError as e:
            print(f"  ! {title} 來源清單失敗：{e}")


def cmd_export(settings: Settings, args: argparse.Namespace) -> int:
    from .exporter import export_all

    run = new_run_dir(settings.exports_dir)
    print(f"匯出到 {run}")
    with _connect(_src(settings)) as src:
        result = export_all(src, run)
        _collect_sources(src, args.source_hours, run)
    if result["errors"]:
        print(f"完成，但有 {len(result['errors'])} 類匯出失敗，詳見 raw/_errors.json")
        return 2
    print("完成。下一步：python splunk_migrate.py transform")
    return 0


def cmd_transform(settings: Settings, args: argparse.Namespace) -> int:
    from .report import transform_report
    from .transform import transform_run

    run = resolve_run(settings.exports_dir, args.run)
    from .action_map import load_action_map

    action_map = load_action_map(settings.action_map_file)
    if action_map:
        pairs = ", ".join(f"{k} → {v.get('to', '不搬移')}" for k, v in action_map.items())
        print(f"套用 alert action 對照檔 {settings.action_map_file}：{pairs}")
    summary = transform_run(run, action_map)
    write_text_bom(run / "report.md", transform_report(run, settings.skip_steps))
    for k, v in summary.items():
        print(f"  {k}: {v}")
    print(f"報告：{run / 'report.md'}")
    print(f"切換日要啟用的本機 input 勾選清單：{run / 'cutover-confirm.txt'}")
    return 0


def cmd_import(settings: Settings, args: argparse.Namespace) -> int:
    from .importer import import_all
    from .report import import_report

    run = resolve_run(settings.exports_dir, args.run)
    print(("套用模式" if args.apply else "Dry-run 模式（不寫入，加 --apply 才會寫入）") + f"：{run}")
    only = set(args.only.split(",")) if args.only else None
    with _connect(_dst(settings)) as dst:
        res = import_all(dst, run, settings, apply=args.apply, overwrite=args.overwrite,
                         reset_passwords=args.reset_passwords, only=only)
    ts = timestamp()
    write_json(run / f"import-{ts}.json", res.items)
    out = run / f"import-{ts}{'' if args.apply else '-dryrun'}.md"
    write_text_bom(out, import_report(res, apply=args.apply, overwrite=args.overwrite))
    for kind, counter in res.counts().items():
        print(f"  {kind}: {dict(counter)}")
    print(f"報告：{out}")
    if (run / "users-temp-passwords.csv").exists() and args.apply:
        print(f"使用者暫時密碼：{run / 'users-temp-passwords.csv'}（請妥善保管，發送後刪除）")
    return 1 if res.errors() else 0


def cmd_verify(settings: Settings, args: argparse.Namespace) -> int:
    from .report import verify_report
    from .verify import is_clean, verify

    run = resolve_run(settings.exports_dir, args.run)
    with _connect(_dst(settings)) as dst:
        result = verify(dst, run, settings.skip_steps)
    out = run / f"verify-{timestamp()}.md"
    write_text_bom(out, verify_report(result))
    clean = is_clean(result)
    print(("全部一致" if clean else "有缺少或不一致的項目") + f"，報告：{out}")
    return 0 if clean else 1


def cmd_sources(settings: Settings, args: argparse.Namespace) -> int:
    ts = timestamp()
    print(f"近 {args.hours} 小時仍送資料到舊主機的來源：")
    with _connect(_src(settings)) as src:
        _collect_sources(src, args.hours, settings.exports_dir, suffix=f"-{ts}")
    if args.target:
        print(f"近 {args.hours} 小時已送到新主機的 syslog 來源：")
        with _connect(_dst(settings)) as dst:
            _collect_sources(dst, args.hours, settings.exports_dir, suffix=f"-target-{ts}", syslog_only=True)
    return 0


def cmd_apps(settings: Settings, args: argparse.Namespace) -> int:
    from .apps import inventory, render

    with _connect(_src(settings)) as src, _connect(_dst(settings)) as dst:
        inv = inventory(src, dst)
    out = settings.exports_dir / f"apps-{timestamp()}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    write_text_bom(out, render(inv))
    missing = [n for n in inv["used"] if n not in inv["dst_actions"]]
    print(f"舊主機 alert 使用 {len(inv['used'])} 種非內建 action；新主機沒有的：{', '.join(missing) or '無'}")
    print(f"報告：{out}")
    return 0


def cmd_channels(settings: Settings, args: argparse.Namespace) -> int:
    from .channels import collect, draft_action_map, dump, render

    with _connect(_src(settings)) as src:
        groups = collect(src, args.action, args.param)
    ts = timestamp()
    settings.exports_dir.mkdir(parents=True, exist_ok=True)
    md = settings.exports_dir / f"channels-{ts}.md"
    draft = settings.exports_dir / f"action-map.draft-{ts}.json"
    write_text_bom(md, render(groups, args.action, args.param))
    write_text_bom(draft, dump(draft_action_map(groups, args.action, args.param)))
    total = sum(len(v) for v in groups.values())
    print(f"{total} 個 alert 啟用 {args.action}，分送到 {len(groups)} 個 {args.param}")
    print(f"清單：{md}")
    print(f"對照檔草稿：{draft}（填好 hook 後另存成 action-map.json）")
    return 0


def cmd_mm_resolve(settings: Settings | None, args: argparse.Namespace) -> int:
    """開發機用：不需要 Splunk 設定，只讀 MM_URL / MM_TOKEN / MM_PROXY。"""
    import json
    import os

    from .channels import dump
    from .mattermost import MattermostClient, local_hook_names, resolve

    draft_path = Path(args.draft)
    draft = json.loads(draft_path.read_text(encoding="utf-8-sig"))
    client = MattermostClient(os.environ.get("MM_URL", ""), os.environ.get("MM_TOKEN", ""),
                              proxy=os.environ.get("MM_PROXY") or None)
    resolved, md = resolve(draft, client, local_hook_names(Path(args.hooks)))
    out_dir = Path(args.out) if args.out else draft_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = timestamp()
    out_json = out_dir / f"action-map.resolved-{ts}.json"
    out_md = out_dir / f"mm-channels-{ts}.md"
    write_text_bom(out_json, dump(resolved))
    write_text_bom(out_md, md)
    print(md.splitlines()[2])
    print(f"報告：{out_md}")
    print(f"對照檔：{out_json}")
    return 0


def cmd_cutover(settings: Settings, args: argparse.Namespace) -> int:
    from .cutover import cutover, rollback

    run = resolve_run(settings.exports_dir, args.run)
    with _connect(_dst(settings)) as dst:
        if args.rollback:
            result = rollback(dst, run, apply=args.apply)
            items = result["disabled"]
            verb = "停用"
        else:
            result = cutover(dst, run, apply=args.apply)
            items = result["enabled"]
            verb = "啟用"
    prefix = "" if args.apply else "（dry-run）預計"
    print(f"{prefix}{verb} {len(items)} 個物件")
    for i in items:
        print(f"  {i['kind']}: {i['target']}")
    for n in result.get("notes", []):
        print(f"  - {n}")
    for m in result.get("manual", []):
        print(f"  ! 無法自動{verb}，請人工處理：{m}")
    for e in result["errors"]:
        print(f"  ✘ {e['target']}: {e['error']}")
    if not args.apply:
        print("加 --apply 才會實際執行")
    return 1 if result["errors"] else 0


def cmd_diff_alert(settings: Settings, args: argparse.Namespace) -> int:
    from .alert_diff import list_all, render

    with _connect(_src(settings)) as src, _connect(_dst(settings)) as dst:
        src_all, dst_all = list_all(src), list_all(dst)
    md, n = render(args.name, src_all, dst_all, dst_name=args.dst_name, app=args.app,
                   src_owner=args.src_owner, dst_owner=args.dst_owner)
    out = settings.exports_dir / f"diff-alert-{timestamp()}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    write_text_bom(out, md)
    print(f"不同的設定：{n} 項" if n is not None else "無法唯一選定要比對的物件，請看報告裡的候選清單")
    print(f"報告：{out}")
    return 0 if n is not None else 1


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="splunk-migrate", description="Splunk 8.0.2 → 10.6.2.5 設定搬移工具")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--env", default=".env", help="設定檔路徑（預設 .env）")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("check", help="測試新舊主機連線、版本與 admin 權限")

    sp = sub.add_parser("export", help="從舊主機匯出設定（唯讀）")
    sp.add_argument("--source-hours", type=int, default=168, help="連線來源清單的時間範圍（小時，預設 168）")

    sp = sub.add_parser("transform", help="把匯出結果轉換成可匯入的紀錄，並產生報告")
    sp.add_argument("--run", help="exports 底下的 run 目錄（預設最新）")

    sp = sub.add_parser("import", help="匯入新主機（預設 dry-run）")
    sp.add_argument("--run")
    sp.add_argument("--apply", action="store_true", help="實際寫入")
    sp.add_argument("--overwrite", action="store_true", help="已存在的物件以舊主機為準覆蓋（先備份新主機原內容）")
    sp.add_argument("--reset-passwords", action="store_true", help="已存在的使用者也重設暫時密碼（需搭配 --overwrite）")
    sp.add_argument("--only", help="只處理指定類別，逗號分隔，例如 savedsearches,views")

    sp = sub.add_parser("verify", help="比對來源紀錄與新主機現況")
    sp.add_argument("--run")

    sp = sub.add_parser("sources", help="列出近期仍送資料到舊主機的 forwarder 與 syslog 來源（唯讀）")
    sp.add_argument("--hours", type=int, default=1)
    sp.add_argument("--target", action="store_true", help="另外列出已送到新主機的 syslog 來源")

    sub.add_parser("apps", help="比對兩台主機的 app 與 alert action（兩邊都只讀）")

    sp = sub.add_parser("channels", help="列出舊主機 alert 送往的頻道，並產生 action-map 草稿（唯讀）")
    sp.add_argument("--action", default="mattermost", help="alert action 名稱（預設 mattermost）")
    sp.add_argument("--param", default="param.channel", help="用來分組的參數（預設 param.channel）")

    sp = sub.add_parser("mm-resolve", help="開發機用：以 Mattermost API 查頻道名稱並自動填入 hook（只送 GET）")
    sp.add_argument("--draft", required=True, help="channels 指令產生的 action-map.draft-*.json")
    sp.add_argument("--hooks", default="mattermost-incoming-webhooks/webhooks.json", help="本機 webhook 清單")
    sp.add_argument("--out", help="輸出資料夾（預設與草稿相同）")

    sp = sub.add_parser("diff-alert", help="比對同名 alert / saved search 在兩台主機的設定（兩邊都只讀）")
    sp.add_argument("name", help="alert 名稱（含空白或中文請用引號包起來）")
    sp.add_argument("--dst-name", help="新主機那一筆的名稱（和舊主機不同名時）")
    sp.add_argument("--app", help="只比對這個 app 底下的物件")
    sp.add_argument("--src-owner", help="舊主機有多筆同名時，指定 owner")
    sp.add_argument("--dst-owner", help="新主機有多筆同名時，指定 owner")

    sp = sub.add_parser("cutover", help="切換日：在新主機啟用 alerts 與 inputs（預設 dry-run）")
    sp.add_argument("--run")
    sp.add_argument("--apply", action="store_true")
    sp.add_argument("--rollback", action="store_true", help="依最新紀錄反向停用")
    return p


COMMANDS = {
    "check": cmd_check, "export": cmd_export, "transform": cmd_transform, "import": cmd_import,
    "verify": cmd_verify, "sources": cmd_sources, "cutover": cmd_cutover, "apps": cmd_apps,
    "diff-alert": cmd_diff_alert, "channels": cmd_channels, "mm-resolve": cmd_mm_resolve,
}
NO_SPLUNK_COMMANDS = {"mm-resolve"}


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except AttributeError:
            pass
    args = build_parser().parse_args(argv)
    if getattr(args, "reset_passwords", False) and not args.overwrite:
        print("--reset-passwords 需要搭配 --overwrite")
        return 2
    from .mattermost import MattermostError
    from .overwrite import BackupError

    try:
        if args.cmd in NO_SPLUNK_COMMANDS:
            if Path(args.env).is_file():
                load_env_file(args.env)
            return COMMANDS[args.cmd](None, args)
        settings = load_settings(args.env)
        return COMMANDS[args.cmd](settings, args)
    except (ConfigError, FileNotFoundError) as e:
        print(f"錯誤：{e}")
        return 2
    except (BackupError, SplunkError, MattermostError) as e:
        print(f"錯誤：{e}")
        return 3
    except urllib.error.URLError as e:
        if args.cmd in NO_SPLUNK_COMMANDS:
            print(f"連線失敗：{e.reason}")
            print("請檢查 MM_URL 與 MM_PROXY（開發機連 HTTPS 需經過公司 proxy）")
            return 3
        print(f"連線失敗：{e.reason}")
        print("請檢查 URL、8089 埠是否可連，以及 TLS 設定（SRC_VERIFY_TLS / DST_CA_BUNDLE）")
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
