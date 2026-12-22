"""階段 2：把來源端原始資料轉成可匯入新主機的紀錄（離線，不連任何主機）。

規則都是純函式，方便單元測試。
"""

from __future__ import annotations

import re
from pathlib import Path

from .action_map import apply_action_map, target_actions
from .catalog import (
    BUILTIN_ALERT_ACTIONS,
    BUILTIN_INDEXES,
    BUILTIN_ROLES,
    KINDS,
    Kind,
)
from .records import make_record, to_bool
from .store import read_json, write_json

SYSTEM_OWNERS = {"nobody", "admin", "splunk-system-user"}
INDEX_PATH_KEYS = {"homePath", "coldPath", "thawedPath", "tstatsHomePath", "summaryHomePath", "coldToFrozenDir"}
INDEX_DEFAULT_DIRS = {"homePath": "db", "coldPath": "colddb", "thawedPath": "thaweddb"}
PY2_VERSIONS = {"python", "python2", "python2.7"}


# ---------------------------------------------------------------------------
# 篩選
# ---------------------------------------------------------------------------
def is_custom(kind: Kind, entry: dict) -> bool:
    name = entry.get("name", "")
    if name == "default":
        return False
    if kind.name == "indexes":
        return name not in BUILTIN_INDEXES and not name.startswith("_")
    if kind.name == "roles":
        return name not in BUILTIN_ROLES
    # 其他類別：只有本機（local）定義的物件才是 removable，default 層的不搬
    return bool((entry.get("acl") or {}).get("removable"))


# ---------------------------------------------------------------------------
# 欄位清理
# ---------------------------------------------------------------------------
def strip_meta(content: dict) -> dict:
    return {k: v for k, v in content.items() if not k.startswith("eai:") or k == "eai:data"}


def strip_defaults(content: dict, defaults: dict | None) -> dict:
    """去掉和來源端 [default] stanza 相同的值，只保留真正自訂的設定。"""
    if not defaults:
        return dict(content)
    out = {}
    for k, v in content.items():
        if k in defaults and str(defaults[k]) == str(v) and k != "disabled":
            continue
        out[k] = v
    return out


# ---------------------------------------------------------------------------
# 各類別規則
# ---------------------------------------------------------------------------
def rule_indexes(rec: dict) -> None:
    c = rec["content"]
    name = rec["name"]
    for key in list(c):
        if key in INDEX_PATH_KEYS or key.endswith("_expanded"):
            val = str(c.pop(key))
            if key in INDEX_DEFAULT_DIRS:
                default = f"$SPLUNK_DB/{name}/{INDEX_DEFAULT_DIRS[key]}"
                if val and val.replace("\\", "/") != default:
                    rec["warnings"].append(f"{key} 原本是自訂路徑 `{val}`，新主機改用預設 `{default}`")


def rule_savedsearches(rec: dict, known_actions: set[str] | frozenset[str] = frozenset()) -> None:
    """known_actions：對照檔指定的目標 action（已確認新主機有），不再警告。"""
    c = rec["content"]
    for key, val in c.items():
        m = re.fullmatch(r"action\.([^.]+)", key)
        if m and to_bool(val) and m.group(1) not in BUILTIN_ALERT_ACTIONS | set(known_actions):
            rec["warnings"].append(f"使用自訂 alert action `{m.group(1)}`，新主機必須先安裝提供它的 app")
    if to_bool(c.get("action.script")) or c.get("action.script.filename"):
        rec["warnings"].append("使用 script alert action（已在 10.x 淘汰），請改寫為 custom alert action")


def input_type(stanza: str) -> str:
    if "://" in stanza:
        return stanza.split("://", 1)[0]
    return stanza


def rule_inputs(rec: dict) -> None:
    stanza = rec["name"]
    itype = input_type(stanza)
    c = rec["content"]
    if itype in {"monitor", "batch", "fschange"}:
        rec["manual"].append(f"本機檔案 input `{stanza}`：請確認新主機上有此路徑，並在 cutover-confirm.txt 勾選後才會啟用")
    elif itype == "script":
        rec["manual"].append(f"scripted input `{stanza}`：請確認腳本在新主機可執行，並在 cutover-confirm.txt 勾選後才會啟用")
        if stanza.endswith(".py") and str(c.get("python.version", "")) in PY2_VERSIONS | {""}:
            rec["warnings"].append("Python scripted input：8.0.2 可能以 Python 2 執行，10.x 只支援 Python 3")
    elif itype not in {"tcp", "udp", "splunktcp", "splunktcp-ssl", "http"}:
        rec["manual"].append(f"input 類型 `{itype}` 無法由 cutover 自動啟用，請人工確認")
    if itype == "http" and "://" in stanza:
        rec["warnings"].append("HEC token：token 值已保留，forwarder / 客戶端不需要更換")
    for key in c:
        if key.lower() in {"sslpassword", "servercert", "sslrootcapath", "rootca", "sslcertpath"}:
            rec["warnings"].append(f"含憑證設定 `{key}`：10.x 不接受 SHA-1 憑證，請確認新主機上的憑證檔")
            break


def rule_outputs(rec: dict) -> None:
    rec["warnings"].append("All-in-one 主機有 outputs 設定，請確認新主機是否仍需要轉送")


def rule_views(rec: dict) -> None:
    xml = str(rec["content"].get("eai:data", ""))
    head = xml[:2000]
    if re.search(r"<\s*html", head):
        rec["warnings"].append("HTML dashboard：10.x 已淘汰，需改寫為 Simple XML 或 Dashboard Studio")
    if re.search(r'script\s*=\s*"', head) or ".js" in head:
        rec["warnings"].append("含自訂 JavaScript：10.x 使用 jQuery 3.5，請確認相容性")
    if re.search(r"<\s*(dashboard|form)\b", head) and not re.search(r'version\s*=\s*"1\.1"', head):
        rec["warnings"].append('Simple XML 未宣告 version="1.1"（jQuery 3.5）：請在新主機確認顯示正常')


def rule_common(rec: dict) -> None:
    pyver = str(rec["content"].get("python.version", ""))
    if pyver in PY2_VERSIONS:
        rec["warnings"].append(f"python.version = {pyver}：10.x 不支援 Python 2")


RULES = {
    "indexes": rule_indexes,
    "savedsearches": rule_savedsearches,
    "inputs": rule_inputs,
    "outputs": rule_outputs,
    "views": rule_views,
}


def resolve_owner(rec: dict, known_users: set[str]) -> None:
    owner = rec["owner"]
    if owner in SYSTEM_OWNERS or owner in known_users:
        return
    rec["warnings"].append(f"擁有者 `{owner}` 已不存在（孤兒物件），改由 nobody 擁有")
    rec["owner"] = "nobody"
    if rec["sharing"] == "user":
        rec["sharing"] = "app"
        rec["warnings"].append("原本是私人物件，改為 app 層級分享")


def transform_entries(kind: Kind, entries: list[dict], defaults: dict | None, known_users: set[str],
                      action_map: dict | None = None) -> tuple[list[dict], int]:
    records: list[dict] = []
    skipped = 0
    for entry in entries:
        if not is_custom(kind, entry):
            skipped += 1
            continue
        rec = make_record(kind.name, entry)
        content = strip_meta(rec["content"])
        if kind.style == "conf":
            content = strip_defaults(content, defaults)
        rec["content"] = content
        rec["orig_disabled"] = to_bool(content.get("disabled", False))
        if kind.force_disabled:
            content["disabled"] = "1"
        if kind.style == "global":
            rec["app"] = ""
            rec["sharing"] = "system"
        rule_common(rec)
        if kind.name == "savedsearches":
            apply_action_map(rec, action_map)
            rule_savedsearches(rec, target_actions(action_map))
        elif kind.name in RULES:
            RULES[kind.name](rec)
        resolve_owner(rec, known_users)
        records.append(rec)
    return records, skipped


# ---------------------------------------------------------------------------
# 整批轉換
# ---------------------------------------------------------------------------
def known_users_from_raw(raw: Path) -> set[str]:
    users = read_json(raw / "users.json", []) or []
    return {u["name"] for u in users}


def transform_run(run_dir: Path, action_map: dict | None = None) -> dict:
    from .handlers import auth, kvstore, lookups, users

    raw = run_dir / "raw"
    conv = run_dir / "converted"
    conv.mkdir(parents=True, exist_ok=True)
    known = known_users_from_raw(raw)
    summary: dict[str, dict] = {}

    for kind in KINDS:
        entries = read_json(raw / f"{kind.name}.json")
        if entries is None:
            continue
        defaults = read_json(raw / "_defaults" / f"{kind.name}.json")
        records, skipped = transform_entries(kind, entries, defaults, known, action_map)
        write_json(conv / f"{kind.name}.json", records)
        summary[kind.name] = {"total": len(entries), "custom": len(records), "skipped_builtin": skipped}

    summary["users"] = users.transform(raw, conv)
    summary["auth"] = auth.transform(raw, conv)
    summary["lookups"] = lookups.transform(raw, conv, known)
    summary["kvstore_data"] = kvstore.transform(raw, conv)

    write_cutover_confirm(run_dir)
    write_json(run_dir / "converted" / "_summary.json", summary)
    return summary


def write_cutover_confirm(run_dir: Path) -> Path:
    """monitor / script 這類需要人工確認的 input，列成清單讓使用者勾選（去掉開頭的 # ）。"""
    records = read_json(run_dir / "converted" / "inputs.json", []) or []
    lines = [
        "# cutover 時要啟用的本機檔案 / 腳本 input。",
        "# 確認新主機上路徑與腳本都正常後，把該行開頭的「# 」刪掉；保留 # 的項目不會被啟用。",
        "# 格式：app<TAB>stanza",
    ]
    for rec in records:
        if rec["manual"] and not rec["orig_disabled"] and input_type(rec["name"]) in {"monitor", "batch", "script"}:
            lines.append(f"# {rec['app']}\t{rec['name']}")
    path = run_dir / "cutover-confirm.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
