"""產生給人看的 Markdown 報告（UTF-8 with BOM）。"""

from __future__ import annotations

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
}


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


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
              "2. `python splunk_migrate.py import`（dry-run）確認預計動作",
              "3. `python splunk_migrate.py import --apply`",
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
    errs = res.errors()
    lines += ["", f"## 錯誤（{len(errs)}）", "", "| 類別 | 物件 | 訊息 |", "|---|---|---|"]
    lines += [f"| {e['kind']} | {_md_escape(e['target'])} | {_md_escape(e['detail'])} |" for e in errs] or ["| - | - | 無 |"]
    dropped = [i for i in res.items if i["dropped"]]
    lines += ["", f"## 目標端不接受、已丟棄的欄位（{len(dropped)}）", "", "| 類別 | 物件 | 欄位 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(', '.join(i['dropped']))} |" for i in dropped] or ["| - | - | 無 |"]
    others = [i for i in res.items if i["action"] in {"manual", "skipped_missing_app", "skipped_by_setting"}]
    lines += ["", f"## 略過與人工項目（{len(others)}）", "", "| 類別 | 物件 | 說明 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(i['detail'])} |" for i in others] or ["| - | - | 無 |"]
    remapped = [i for i in res.items if i["action"] == "owner_remapped"]
    lines += ["", f"## 擁有者改為 nobody（{len(remapped)}）", "",
              "擁有者在新主機沒有帳號；帳號建立後如需還原，請在新主機手動調整權限。", "",
              "| 類別 | 物件 | 說明 |", "|---|---|---|"]
    lines += [f"| {i['kind']} | {_md_escape(i['target'])} | {_md_escape(i['detail'])} |" for i in remapped] or ["| - | - | 無 |"]
    return "\n".join(lines) + "\n"


def verify_report(result: dict) -> str:
    lines = ["# Splunk 搬移：驗證報告", "", "| 類別 | 來源 | 目標已有 | 缺少 | 只在目標端 |", "|---|---:|---:|---:|---:|"]
    for k, v in result.items():
        if k == "kvstore_counts":
            continue
        if "error" in v:
            lines.append(f"| {k} | 錯誤：{_md_escape(v['error'])} | | | |")
            continue
        lines.append(f"| {k} | {v['source']} | {v['present']} | {len(v['missing'])} | {len(v['target_only'])} |")
    for k, v in result.items():
        if k == "kvstore_counts" or "error" in v:
            continue
        if v["missing"]:
            lines += ["", f"### {k}：目標端缺少", ""] + [f"- {_md_escape(x)}" for x in v["missing"]]
        if v["target_only"]:
            lines += ["", f"### {k}：只存在目標端（工具不會刪除，請人工判斷）", ""] + [f"- {_md_escape(x)}" for x in v["target_only"]]
    kv = result.get("kvstore_counts", {}).get("items", [])
    if kv:
        lines += ["", "## KV Store 資料筆數", "", "| collection | 來源 | 目標 | 一致 |", "|---|---:|---:|---|"]
        lines += [f"| {i['collection']} | {i['source']} | {i['target']} | {'✔' if i['source'] == i['target'] else '✘'} |" for i in kv]
    return "\n".join(lines) + "\n"
