"""轉換後紀錄（record）的共用結構與工具。

record 是可直接寫進 JSON 的 dict：
{
  "kind", "name", "app", "owner", "sharing", "perms": {"read": [...], "write": [...]},
  "content": {...},            # 要送到目標端的欄位
  "orig_disabled": bool,       # 來源端原本是否停用（cutover 判斷用）
  "warnings": [str], "manual": [str]
}
"""

from __future__ import annotations

from typing import Any


def to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on", "t"}


def make_record(kind: str, entry: dict) -> dict:
    acl = entry.get("acl") or {}
    return {
        "kind": kind,
        "name": entry["name"],
        "app": acl.get("app") or "search",
        "owner": acl.get("owner") or "nobody",
        "sharing": acl.get("sharing") or "app",
        "perms": acl.get("perms") or {},
        "content": dict(entry.get("content") or {}),
        "orig_disabled": False,
        "warnings": [],
        "manual": [],
    }


def ns_owner(rec: dict) -> str:
    """建立 / 更新物件時使用的命名空間 owner：私人物件用擁有者，其餘用 nobody。"""
    return rec["owner"] if rec.get("sharing") == "user" else "nobody"


def record_key(rec: dict) -> tuple[str, str, str]:
    owner = rec["owner"] if rec.get("sharing") == "user" else ""
    return (rec.get("app") or "", rec["name"], owner)


def entry_key(entry: dict) -> tuple[str, str, str]:
    acl = entry.get("acl") or {}
    owner = acl.get("owner", "") if acl.get("sharing") == "user" else ""
    return (acl.get("app") or "", entry["name"], owner)


def remap_missing_owner(rec: dict, target_users: set[str] | None) -> str:
    """擁有者在目標端不存在時改由 nobody 擁有（私人物件改為 app 分享）。

    回傳說明文字；沒有變更時回傳空字串。target_users 為 None 表示不檢查。
    """
    owner = rec.get("owner") or "nobody"
    if target_users is None or owner in {"nobody", "splunk-system-user"} or owner in target_users:
        return ""
    rec["owner"] = "nobody"
    note = f"擁有者 `{owner}` 在新主機不存在，改由 nobody 擁有"
    if rec.get("sharing") == "user":
        rec["sharing"] = "app"
        note += "（私人物件改為 app 分享）"
    return note


def conf_defaults(entries: list[dict]) -> dict | None:
    """conf 類別的 [default] stanza（優先取 system app 的），用來去除未自訂的繼承值。"""
    candidates = [e for e in entries if e.get("name") == "default"]
    if not candidates:
        return None
    candidates.sort(key=lambda e: 0 if (e.get("acl") or {}).get("app") == "system" else 1)
    return candidates[0].get("content") or {}


def label(rec: dict) -> str:
    who = f"@{rec['owner']}" if rec.get("sharing") == "user" else ""
    return f"{rec.get('app') or '-'}/{rec['name']}{who}"
