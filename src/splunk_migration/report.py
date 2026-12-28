"""產生給人看的 Markdown 報告（UTF-8 with BOM）。"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from .catalog import BUILTIN_APPS, KINDS
from .records import label, to_bool
from .results import Results
from .store import read_json

ACTION_ZH = {
    "created": "已建立", "updated": "已更新", "written": "已寫入",
    "planned_create": "預計建立", "planned_update": "預計更新", "planned_write": "預計寫入",
    "skipped_exists": "已存在略過", "skipped_missing_app": "缺 app 略過",
    "skipped_external": "外部帳號略過", "unchanged": "內容相同", "manual": "需人工", "error": "錯誤",
    "owner_remapped": "擁有者改 nobody", "skipped_by_setting": "依設定不搬移",
    "same_name_elsewhere": "同名但位置不同", "defaults_unknown": "取不到預設值",
}


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _rewrite_section(records: list[dict]) -> list[str]:
    """alert action 改寫結果；沒有用對照檔時不顯示。"""
    items = [(rec, o) for rec in records for o in rec.get("action_rewrites", [])]
    if not items:
        return []
    done = Counter((o["from"], o["to"], o["route"]) for _, o in items if o["ok"])
    failed = [(rec, o) for rec, o in items if not o["ok"]]
    lines = ["", "## alert action 改寫結果", "",
             f"已改寫 {sum(n for (_, b, _r), n in done.items() if b)} 個、不搬移 {sum(n for (_, b, _r), n in done.items() if not b)} 個、未改寫 {len(failed)} 個（未改寫的保留原設定，見人工處理項目）。", "",
             "| 舊 action | 新 action | webhook / 處理 | alert 數 |", "|---|---|---|---:|"]
    lines += [f"| {a} | {b or '—'} | {_md_escape(r) or '—'} | {n} |" for (a, b, r), n in sorted(done.items())]
    lines += [f"| {o['from']} | **未改寫**：{_md_escape(label(rec))} | | |" for rec, o in failed]
    return lines


def transform_report(run_dir: Path, skip_steps: frozenset[str] = frozenset()) -> str:
    raw, conv = run_dir / "raw", run_dir / "converted"
    meta = read_json(raw / "_meta.json", {}) or {}
    summary = read_json(conv / "_summary.json", {}) or {}
    errors = read_json(raw / "_errors.json", {}) or {}
    lines = [
        "# Splunk 搬移：轉換報告",
        "",
        f"- 來源：{meta.get('source_server', '')}（{meta.get('source_version', '')}）",
        f"- 匯出時間：{meta.get('exported_at', '')}",
        "",
        "## 各類別數量",
        "",
        "| 類別 | 來源總數 | 要搬（自訂） | 略過（內建 / default） |",
        "|---|---:|---:|---:|",
    ]
    for name, s in summary.items():
        lines.append(f"| {name} | {s.get('total', '')} | {s.get('custom', '')} | {s.get('skipped_builtin', '')} |")

    if errors:
        lines += ["", "## 匯出錯誤", ""]
        lines += [f"- **{k}**：{_md_escape(v)}" for k, v in errors.items()]

    no_defaults = [k.name for k in KINDS if k.style == "conf" and read_json(conv / f"{k.name}.json")
                   and not (raw / "_defaults" / f"{k.name}.json").is_file()]
    if no_defaults:
        lines += ["", f"> 取不到舊主機的 [default]：{', '.join(no_defaults)}。這些類別會連同 8.0.2 的預設值一起搬移；如果該設定檔本來就沒有 [default]，可以忽略。"]

    # App 清單
    apps = read_json(raw / "apps.json", []) or []
    third = [a for a in apps if a["name"] not in BUILTIN_APPS]
    lines += ["", "## App / TA（需人工安裝相容 10.6 的版本）", "",
              ("目標端沒有的 app，其下物件在 import 時會略過。請先到 Splunkbase 下載相容 10.6 的版本安裝；"
               "自行開發的 app 請確認已改為 Python 3、jQuery 3.5。"), "",
              "| app | 名稱 | 版本 | 停用 |", "|---|---|---|---|"]
    for a in sorted(third, key=lambda a: a["name"]):
        c = a.get("content") or {}
        lines.append(f"| {a['name']} | {_md_escape(c.get('label', ''))} | {c.get('version', '')} | "
                     f"{'是' if to_bool(c.get('disabled', False)) else ''} |")

    lines += _rewrite_section(read_json(conv / "savedsearches.json", []) or [])

    # 警告與人工項目
    warn_lines, manual_lines = [], []
    for kind in [k.name for k in KINDS] + ["lookups"]:
        for rec in read_json(conv / f"{kind}.json", []) or []:
            for w in rec.get("warnings", []):
                warn_lines.append(f"| {kind} | {_md_escape(label(rec))} | {_md_escape(w)} |")
            for m in rec.get("manual", []):
                manual_lines.append(f"| {kind} | {_md_escape(label(rec))} | {_md_escape(m)} |")
    if "auth" in skip_steps:
        manual_lines.append("| auth | * | 依 SKIP_STEPS 設定不搬移：LDAP / SAML 驗證設定請在新主機人工設定 |")
    else:
        auth = read_json(conv / "auth.json", {}) or {}
        for m in auth.get("manual", []):
            manual_lines.append(f"| auth | {auth.get('auth_type', '')} | {_md_escape(m)} |")
        for s in auth.get("strategies", []):
            manual_lines.append(f"| auth | {s['name']} | LDAP bind 密碼無法匯出，請在 .env 設定 LDAP_BIND_PASSWORD_<STRATEGY> |")
    if "users" in skip_steps:
        manual_lines.append("| users | * | 依 SKIP_STEPS 設定不搬移：本機帳號請在新主機人工建立 |")
    else:
        ext = read_json(conv / "users_external.json", []) or []
        if ext:
            manual_lines.append(f"| users | （{len(ext)} 個） | LDAP/SAML 帳號不建立本機帳號，登入時自動建立 |")

    lines += ["", f"## 人工處理項目（{len(manual_lines)}）", "", "| 類別 | 物件 | 說明 |", "|---|---|---|"]
    lines += manual_lines or ["| - | - | 無 |"]
    lines += ["", f"## 警告（{len(warn_lines)}）", "", "| 類別 | 物件 | 說明 |", "|---|---|---|"]
    lines += warn_lines or ["| - | - | 無 |"]
    lines += ["", "## 下一步", "",
              "1. 處理上面的人工項目（安裝 app、帳號與驗證設定）；擁有者在新主機不存在的物件，import 時會改由 nobody 擁有",
              "2. `python splunk_migrate.py import --overwrite`（dry-run）確認預計動作；`--overwrite` 會以舊主機為準覆蓋同名設定",
              "3. `python splunk_migrate.py import --apply --overwrite`",
              "4. 匯入後建議重新啟動新主機的 Splunk，讓 conf 類設定（props / transforms / inputs）完整生效",
              "5. `python splunk_migrate.py verify`",
              "6. 編輯 `cutover-confirm.txt`，勾選切換日要啟用的本機檔案 / 腳本 input"]
    return "\n".join(lines) + "\n"


def import_report(res: Results, *, apply: bool, overwrite: bool) -> str:
    mode = "套用（--apply）" if apply else "Dry-run（未寫入）"
    lines = [f"# Splunk 搬移：匯入報告（{mode}{'，--overwrite' if overwrite else ''}）", "",
             "## 摘要", "", "| 類別 | 結果 |", "|---|---|"]
    for kind, counter in res.counts().items():
        detail = "、".join(f"{ACTION_ZH.get(a, a)} {n}" for a, n in sorted(counter.items()))
        lines.append(f"| {kind} | {detail} |")
    changes = [i for i in res.items if i["action"] in {"planned_create", "planned_update", "created", "updated"}]
    lines += ["", f"## {'已執行' if apply else '預計'}的動作（{len(changes)}）", "",
              "| 類別 | 物件 | 動作 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {ACTION_ZH[i['action']]} |" for i in changes] or ["| - | - | 無 |"]
    errs = res.errors()
    lines += ["", f"## 錯誤（{len(errs)}）", "", "| 類別 | 物件 | 訊息 |", "|---|---|---|"]
    lines += [f"| {e['kind']} | {_md_escape(e['target'])} | {_md_escape(e['detail'])} |" for e in errs] or ["| - | - | 無 |"]
    dropped = [i for i in res.items if i["dropped"]]
    lines += ["", f"## 目標端不接受、已丟棄的欄位（{len(dropped)}）", "", "| 類別 | 物件 | 欄位 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(', '.join(i['dropped']))} |" for i in dropped] or ["| - | - | 無 |"]
    reset = [i for i in res.items if i.get("reset")]
    lines += ["", f"## 覆蓋時還原為新主機預設值的欄位（{len(reset)}）", "",
              "這些欄位在新主機被改過，但舊主機沒有自訂。原值在 `overwritten-*.json`（只有 `--apply` 時產生）。", "",
              "| 類別 | 物件 | 欄位 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(', '.join(i['reset']))} |" for i in reset] or ["| - | - | 無 |"]
    dup = [i for i in res.items if i["action"] == "same_name_elsewhere"]
    lines += ["", f"## 同名但位置不同（{len(dup)}）", "",
              "新主機上另有同名的物件在其他 app，或是私人物件。工具不會覆蓋或停用它們，請人工判斷，避免切換後重複告警。", "",
              "| 類別 | 舊主機物件 | 新主機的同名物件 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(i['detail'])} |" for i in dup] or ["| - | - | 無 |"]
    kept = [i for i in res.items if i["kind"] == "inputs" and i["detail"].startswith("新主機已啟用")]
    if kept:
        lines += ["", f"## 維持啟用的 input（{len(kept)}）", ""] + [f"- {_md_escape(i['target'])}" for i in kept]
    others = [i for i in res.items if i["action"] in {"manual", "skipped_missing_app", "skipped_by_setting", "defaults_unknown"}]
    lines += ["", f"## 略過與人工項目（{len(others)}）", "", "| 類別 | 物件 | 說明 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(i['detail'])} |" for i in others] or ["| - | - | 無 |"]
    remapped = [i for i in res.items if i["action"] == "owner_remapped"]
    lines += ["", f"## 擁有者改為 nobody（{len(remapped)}）", "",
              "擁有者在新主機沒有帳號；帳號建立後如需還原，請在新主機手動調整權限。", "",
              "| 類別 | 物件 | 說明 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(i['detail'])} |" for i in remapped] or ["| - | - | 無 |"]
    return "\n".join(lines) + "\n"


def verify_report(result: dict) -> str:
    lines = ["# Splunk 搬移：驗證報告", "", "| 類別 | 來源 | 目標已有 | 缺少 | 內容不同 | 只在目標端 |",
             "|---|---:|---:|---:|---:|---:|"]
    for k, v in result.items():
        if k == "kvstore_counts":
            continue
        if "error" in v:
            lines.append(f"| {k} | 錯誤：{_md_escape(v['error'])} | | | | |")
            continue
        lines.append(f"| {k} | {v['source']} | {v['present']} | {len(v['missing'])} | "
                     f"{len(v['content_diff']) if 'content_diff' in v else '未比對'} | {len(v['target_only'])} |")
    for k, v in result.items():
        if k == "kvstore_counts" or "error" in v:
            continue
        if v["missing"]:
            lines += ["", f"### {k}：目標端缺少", ""] + [f"- {_md_escape(x)}" for x in v["missing"]]
        if v.get("defaults_unknown"):
            lines += ["", f"> {k}：取不到新主機的 [default]，新主機多改的欄位可能沒有列出來。"]
        if v.get("content_diff"):
            lines += ["", f"### {k}：內容和舊主機不同（只列欄位名稱）", "", "| 物件 | 欄位 |", "|---|---|"]
            lines += [f"| {_md_escape(d['target'])} | {_md_escape(', '.join(d['fields']))} |" for d in v["content_diff"]]
        if v["target_only"]:
            lines += ["", f"### {k}：只存在目標端（工具不會刪除，請人工判斷）", ""] + [f"- {_md_escape(x)}" for x in v["target_only"]]
    kv = result.get("kvstore_counts", {}).get("items", [])
    if kv:
        lines += ["", "## KV Store 資料筆數", "", "| collection | 來源 | 目標 | 一致 |", "|---|---:|---:|---|"]
        lines += [f"| {i['collection']} | {i['source']} | {i['target']} | {'✔' if i['source'] == i['target'] else '✘'} |" for i in kv]
    return "\n".join(lines) + "\n"
