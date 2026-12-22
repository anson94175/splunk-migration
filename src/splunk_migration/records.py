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


def label(rec: dict) -> str:
    who = f"@{rec['owner']}" if rec.get("sharing") == "user" else ""
    return f"{rec.get('app') or '-'}/{rec['name']}{who}"
