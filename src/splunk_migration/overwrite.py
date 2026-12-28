"""「以舊主機為準」覆蓋新主機時用到的比對規則（純函式）與覆蓋前備份。"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

from .catalog import BUILTIN_ALERT_ACTIONS, KINDS, Kind
from .client import SplunkClient, SplunkError
from .records import conf_defaults, entry_key, record_key, remap_missing_owner, to_bool
from .store import read_json, timestamp, write_json

ACTION_SWITCH = re.compile(r"action\.[^.]+")
SECRET_SETTING = re.compile(r"password|token|secret|url|credential|header", re.IGNORECASE)
# 內建 action 裡可以直接清空的文字欄位；其他欄位（布林、數字）清空可能不合法
CLEARABLE = re.compile(r"action\.email\.(to|cc|bcc|from|reply_to|subject(\..+)?|message\..+|footer\.text)")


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


def fetch_conf_defaults(client: SplunkClient, kind: Kind, entries: list[dict]) -> dict | None:
    """conf 檔的 [default] 值；取不到時回傳 None。

    物件清單通常不會包含 [default]，所以清單裡沒有時要另外查（只送 GET）。
    """
    found = conf_defaults(entries)
    if found is not None:
        return found
    conf = kind.endpoint.split("conf-", 1)[1]
    try:
        hits = client.list_entries(client.ns(kind.endpoint, "nobody", "system", "default"))
        found = conf_defaults(hits)
        if found:
            return found
    except SplunkError:
        pass
    try:  # properties/<conf>/<stanza>：每個 entry 是一個欄位，content 就是值
        hits = client.list_entries(client.ns(f"properties/{conf}", "nobody", "system", "default"))
        return {e["name"]: e["content"] for e in hits if not isinstance(e.get("content", {}), dict)} or None
    except SplunkError:
        return None


def reset_defaults(client: SplunkClient, kind: Kind, entries: list[dict]) -> dict | None:
    """還原欄位時用的預設值。saved search 的 action.<名稱>.<欄位> 預設值在 alert_actions.conf，要另外合併。"""
    defaults = fetch_conf_defaults(client, kind, entries)
    if kind.name != "savedsearches" or defaults is None:
        return defaults
    merged = {"dispatchAs": "owner"}  # 規格書的預設值，不在 [default] 裡
    try:
        for e in client.list_entries(client.ns("configs/conf-alert_actions")):
            for k, v in (e.get("content") or {}).items():
                if not k.startswith("eai:") and k != "disabled" and not SECRET_SETTING.search(k):
                    merged[f"action.{e['name']}.{k}"] = v
    except SplunkError:
        pass  # 查不到時，leftover_resets 會保留無法判斷的欄位
    return {**merged, **defaults}


def _unknown_action_setting(key: str) -> bool:
    """不知道預設值、也不能直接清空的 alert action 欄位，例如 action.email.use_tls。"""
    parts = key.split(".")
    return (parts[0] == "action" and len(parts) > 2 and parts[2] != "param" and not CLEARABLE.fullmatch(key))


def _enabled_custom_action(key: str, content: dict) -> bool:
    """key 屬於新主機上已啟用的非內建 alert action（例如 action.mattermost.param.url）。"""
    parts = key.split(".")
    return (parts[0] == "action" and len(parts) > 1 and parts[1] not in BUILTIN_ALERT_ACTIONS
            and to_bool(content.get(f"action.{parts[1]}")))


def leftover_resets(payload: dict, target_entry: dict, target_defaults: dict | None) -> dict:
    """新主機有、舊主機沒有自訂的欄位 → 要還原成的值（新主機的預設值）。

    只處理完全在 local 定義的物件（removable）；app 內建物件的值是 10.x 自己的預設，不能動。
    不知道預設值時（None），無法分辨「有人改過」和「10.x 新增的預設值」，只還原已啟用的自訂 alert action。
    alert action 的欄位查不到預設值時也保留原值，因為清空布林或數字欄位可能不合法。
    """
    if not (target_entry.get("acl") or {}).get("removable"):
        return {}
    defaults = target_defaults or {}
    content = target_entry.get("content") or {}
    out = {}
    for key, value in content.items():
        if key in payload or key == "disabled" or key.startswith("eai:"):
            continue
        if target_defaults is None and not _enabled_custom_action(key, content):
            continue
        if key not in defaults and _unknown_action_setting(key):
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


def same_name_elsewhere(rec: dict, entries: list[dict],
                        migrated: set[tuple[str, str, str]] | None = None) -> list[str]:
    """同名但在其他 app，或屬於私人物件的本機自訂物件；migrated 是這次也會搬移的物件，不算衝突。"""
    out = []
    for e in entries:
        acl = e.get("acl") or {}
        if e["name"] != rec["name"] or not acl.get("removable") or entry_key(e) in {record_key(rec)} | (migrated or set()):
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
