"""比對 transform 後的來源紀錄與目標端的實際狀態（只讀目標端，不修改）。

- missing：來源有、目標沒有
- target_only：目標端有、來源沒有的本機自訂物件（例如演練後在舊主機刪除的物件），只列出不刪除
- content_diff：conf 類物件內容和舊主機不同的欄位（只列欄位名稱；不比對啟用狀態）
- KV Store：比對每個 collection 的資料筆數
"""

from __future__ import annotations

from pathlib import Path

from .catalog import KINDS
from .client import SplunkClient, SplunkError
from .handlers import kvstore
from .overwrite import content_diff, fetch_conf_defaults
from .records import entry_key, label, record_key, remap_missing_owner
from .store import read_json
from .transform import is_custom


def _target_users(dst: SplunkClient) -> set[str] | None:
    try:
        return {e["name"] for e in dst.list_entries(dst.svc("authentication/users"))}
    except SplunkError:
        return None


def verify(dst: SplunkClient, run_dir: Path, skip_steps: frozenset[str] = frozenset()) -> dict:
    conv = run_dir / "converted"
    out: dict[str, dict] = {}
    users_on_target = _target_users(dst)
    for kind in KINDS:
        records = read_json(conv / f"{kind.name}.json")
        if records is None:
            continue
        path = dst.svc(kind.endpoint) if kind.style == "global" else dst.ns(kind.endpoint)
        try:
            entries = dst.list_entries(path, kind.list_params)
        except SplunkError as e:
            out[kind.name] = {"error": str(e)}
            continue
        if kind.style == "global":
            target = {("", e["name"], "") for e in entries}
            custom_target = {("", e["name"], "") for e in entries if is_custom(kind, e)}
        else:
            target = {entry_key(e) for e in entries}
            custom_target = {entry_key(e) for e in entries if is_custom(kind, e)}
        if kind.acl and kind.style != "global":  # 與 import 相同：擁有者不存在時視為 nobody
            for r in records:
                remap_missing_owner(r, users_on_target)
        source = {record_key(r) for r in records}
        out[kind.name] = {
            "source": len(source),
            "present": len(source & target),
            "missing": sorted("/".join(filter(None, k)) for k in source - target),
            "target_only": sorted("/".join(filter(None, k)) for k in custom_target - source),
        }
        if kind.style == "conf":
            by_key = {entry_key(e): e for e in entries}
            defaults = fetch_conf_defaults(dst, kind, entries) if records else None
            diffs = []
            for r in records:
                current = by_key.get(record_key(r))
                fields = content_diff(r["content"], current, defaults) if current else []
                if fields:
                    diffs.append({"target": label(r), "fields": fields})
            out[kind.name]["content_diff"] = diffs
            out[kind.name]["defaults_unknown"] = bool(records) and defaults is None

    # lookups
    lk = read_json(conv / "lookups.json", []) or []
    if lk:
        entries = dst.list_entries(dst.ns("data/lookup-table-files"))
        target = {((e.get("acl") or {}).get("app"), e["name"]) for e in entries}
        source = {(r["app"], r["name"]) for r in lk}
        out["lookups"] = {
            "source": len(source),
            "present": len(source & target),
            "missing": sorted(f"{a}/{n}" for a, n in source - target),
            "target_only": [],
        }

    # KV Store 資料筆數
    kv = []
    for item in read_json(conv / "kvstore_data.json", []) or []:
        try:
            n = kvstore.count(dst, item["app"], item["name"])
        except SplunkError as e:
            n = f"錯誤：{e}"
        kv.append({"collection": f"{item['app']}/{item['name']}", "source": item["count"], "target": n})
    out["kvstore_counts"] = {"items": kv}

    # 使用者
    users = [] if "users" in skip_steps else read_json(conv / "users.json", []) or []
    if users:
        names = users_on_target or set()
        src = {u["name"] for u in users}
        out["users"] = {"source": len(src), "present": len(src & names),
                        "missing": sorted(src - names), "target_only": []}
    return out


def is_clean(result: dict) -> bool:
    for k, v in result.items():
        if k == "kvstore_counts":
            if any(i["source"] != i["target"] for i in v["items"]):
                return False
        elif v.get("error") or v.get("missing") or v.get("content_diff"):
            return False
    return True
