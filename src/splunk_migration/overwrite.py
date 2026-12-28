"""「以舊主機為準」覆蓋新主機時用到的比對規則（純函式）與覆蓋前備份。"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

from .catalog import KINDS
from .client import SplunkClient, SplunkError
from .records import entry_key, record_key, remap_missing_owner, to_bool
from .store import read_json, timestamp, write_json

ACTION_SWITCH = re.compile(r"action\.[^.]+")


class BackupError(RuntimeError):
    """覆蓋前備份失敗；此時還沒有寫入任何設定。"""


# ---------------------------------------------------------------------------
# 欄位比對
# ---------------------------------------------------------------------------
def _norm(value: Any) -> str:
    text = "" if value is None else str(value).replace("\r\n", "\n").strip()
    return {"true": "1", "false": "0"}.get(text.lower(), text)


def same_value(a: Any, b: Any) -> bool:
    """1/true、0/false 視為相同；沒有這個欄位等同空字串。"""
    return _norm(a) == _norm(b)


def leftover_resets(payload: dict, target_entry: dict, target_defaults: dict | None) -> dict:
    """新主機有、舊主機沒有自訂的欄位 → 要還原成的值（新主機的預設值）。

    只處理完全在 local 定義的物件（removable）；app 內建物件的值是 10.x 自己的預設，不能動。
    """
    if not (target_entry.get("acl") or {}).get("removable"):
        return {}
    defaults = target_defaults or {}
    out = {}
    for key, value in (target_entry.get("content") or {}).items():
        if key in payload or key == "disabled" or key.startswith("eai:"):
            continue
        fallback = "0" if ACTION_SWITCH.fullmatch(key) else ""
        default = defaults.get(key, fallback)
        if same_value(value, default) or (fallback == "0" and not to_bool(value) and not to_bool(default)):
            continue
        out[key] = default
    return out


def content_diff(payload: dict, target_entry: dict, target_defaults: dict | None) -> list[str]:
    """和新主機現況不同的欄位名稱（不含值）；不比對 disabled，因為啟用狀態由 cutover 決定。"""
    current = target_entry.get("content") or {}
    changed = {k for k, v in payload.items() if k != "disabled" and not same_value(v, current.get(k))}
    return sorted(changed | set(leftover_resets(payload, target_entry, target_defaults)))


# ---------------------------------------------------------------------------
# 同名物件
# ---------------------------------------------------------------------------
def stanza_key(name: str) -> str:
    """udp://:514 和 udp://514 是同一個 input。"""
    return name.replace("://:", "://", 1)


def is_enabled(entry: dict) -> bool:
    return not to_bool((entry.get("content") or {}).get("disabled", False))


def enabled_input_names(entries: list[dict]) -> set[str]:
    """新主機已啟用的 input 名稱，不分 app（不同 app 的同名 stanza 會互相影響）。"""
    return {stanza_key(e["name"]) for e in entries if is_enabled(e)}


def same_name_elsewhere(rec: dict, entries: list[dict]) -> list[str]:
    """同名但在其他 app，或屬於私人物件的本機自訂物件。"""
    out = []
    for e in entries:
        acl = e.get("acl") or {}
        if e["name"] != rec["name"] or not acl.get("removable") or entry_key(e) == record_key(rec):
            continue
        out.append(f"app={acl.get('app', '')} owner={acl.get('owner', '')} sharing={acl.get('sharing', '')}"
                   f"（{'啟用' if is_enabled(e) else '停用'}）")
    return out


# ---------------------------------------------------------------------------
# 覆蓋前備份
# ---------------------------------------------------------------------------
def backup_targets(dst: SplunkClient, run_dir: Path, *, apps: set[str], users_on_target: set[str] | None,
                   selected: set[str]) -> Path | None:
    """把即將被覆蓋的物件（新主機的原始內容與 ACL）寫成一份檔案；沒有要覆蓋的物件時回傳 None。

    必須在第一次寫入之前呼叫；任何失敗都拋出 BackupError。
    """
    from .handlers import lookups

    conv = run_dir / "converted"
    out: dict[str, list] = {}
    try:
        for kind in KINDS:
            records = copy.deepcopy(read_json(conv / f"{kind.name}.json", []) or [])
            if kind.name not in selected or not records:
                continue
            is_global = kind.style == "global"
            if kind.acl and not is_global:
                for rec in records:
                    remap_missing_owner(rec, users_on_target)
            keys = {record_key(r) for r in records if is_global or r["app"] in apps}
            path = dst.svc(kind.endpoint) if is_global else dst.ns(kind.endpoint)
            hits = [e for e in dst.list_entries(path, kind.list_params)
                    if (("", e["name"], "") if is_global else entry_key(e)) in keys]
            if hits:
                out[kind.name] = hits
        if "lookups" in selected:
            hits = lookups.current_contents(dst, run_dir, apps, users_on_target)
            if hits:
                out["lookups"] = hits
        if not out:
            return None
        path = run_dir / f"overwritten-{timestamp()}.json"
        write_json(path, out)
        return path
    except (SplunkError, OSError) as e:
        raise BackupError(f"覆蓋前備份失敗，沒有寫入任何設定：{e}") from e
