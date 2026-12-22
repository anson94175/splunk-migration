"""兩台主機的 app 與 alert action 盤點（兩邊都只做 GET）。

用途：
- 比對 app 版本，確認新主機已安裝搬移所需的 app。
- 列出 alert action 的參數 key，用來填寫 action-map.json（例如 mattermost → Better Webhook）。
參數值一律遮蔽（webhook URL 常含 token），只顯示長度與 URL 的主機名稱。
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from .catalog import BUILTIN_ALERT_ACTIONS, BUILTIN_APPS
from .client import SplunkClient
from .records import to_bool


def _md(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def mask(value: object) -> str:
    text = str(value)
    if not text:
        return "（空）"
    if re.match(r"^[a-z][a-z0-9+.-]*://", text, re.IGNORECASE):
        parts = urlsplit(text)
        return f"{parts.scheme}://{parts.hostname or ''}/…（{len(text)} 字元）"
    return f"（{len(text)} 字元）"


def app_versions(client: SplunkClient) -> dict[str, dict]:
    out = {}
    for e in client.list_entries(client.svc("apps/local")):
        c = e.get("content") or {}
        out[e["name"]] = {"label": c.get("label", ""), "version": c.get("version", ""),
                          "disabled": to_bool(c.get("disabled", False))}
    return out


def alert_actions(client: SplunkClient) -> dict[str, dict]:
    """非內建 alert action：名稱 → {app, label, params}。"""
    out = {}
    for e in client.list_entries(client.svc("alerts/alert_actions")):
        if e["name"] in BUILTIN_ALERT_ACTIONS:
            continue
        c = e.get("content") or {}
        out[e["name"]] = {
            "app": (e.get("acl") or {}).get("app", ""),
            "label": c.get("label", ""),
            "params": sorted(k for k in c if k.startswith("param.")),
        }
    return out


def used_action_keys(src: SplunkClient) -> dict[str, dict]:
    """舊主機自訂 alert 實際啟用的非內建 action：名稱 → {alerts: 數量, keys: {key: (次數, 範例)}}。"""
    usage: dict[str, dict] = defaultdict(lambda: {"alerts": 0, "keys": Counter(), "sample": {}})
    for e in src.list_entries(src.ns("configs/conf-savedsearches")):
        if not (e.get("acl") or {}).get("removable"):
            continue
        c = e.get("content") or {}
        for key, val in c.items():
            m = re.fullmatch(r"action\.([^.]+)", key)
            if not m or not to_bool(val) or m.group(1) in BUILTIN_ALERT_ACTIONS:
                continue
            name = m.group(1)
            u = usage[name]
            u["alerts"] += 1
            prefix = f"action.{name}."
            for k, v in c.items():
                if k.startswith(prefix):
                    sub = k[len(prefix):]
                    u["keys"][sub] += 1
                    if v not in ("", None) and sub not in u["sample"]:
                        u["sample"][sub] = mask(v)
    return dict(usage)


def inventory(src: SplunkClient, dst: SplunkClient) -> dict:
    return {
        "src_apps": app_versions(src), "dst_apps": app_versions(dst),
        "src_actions": alert_actions(src), "dst_actions": alert_actions(dst),
        "used": used_action_keys(src),
    }


def _status(s: dict | None, d: dict | None) -> str:
    if s and not d:
        return "只在舊主機"
    if d and not s:
        return "只在新主機"
    return "相同" if s["version"] == d["version"] else "版本不同"


def _ver(a: dict | None) -> str:
    if not a:
        return ""
    return a["version"] + ("（停用）" if a["disabled"] else "")


def render(inv: dict) -> str:
    sa, da = inv["src_apps"], inv["dst_apps"]
    lines = ["# App 與 alert action 盤點", "", "## App 比對（不含 Splunk 內建 app）", "",
             "| app | 名稱 | 舊主機版本 | 新主機版本 | 狀態 |", "|---|---|---|---|---|"]
    for name in sorted((set(sa) | set(da)) - BUILTIN_APPS):
        s, d = sa.get(name), da.get(name)
        lab = (d or s)["label"]
        lines.append(f"| {name} | {_md(lab)} | {_ver(s)} | {_ver(d)} | {_status(s, d)} |")

    dst_actions = inv["dst_actions"]
    lines += ["", "## 舊主機 alert 使用的 action", "",
              "| action | 使用的 alert 數 | 新主機有這個 action |", "|---|---:|---|"]
    for name, u in sorted(inv["used"].items()):
        lines.append(f"| {name} | {u['alerts']} | {'有' if name in dst_actions else '**沒有**'} |")

    lines += ["", "## 舊主機 alert 裡的 action 參數（值已遮蔽）", "",
              "填寫 action-map.json 時，樣板用 `{key}` 引用這裡的 key，例如 `{param.webhook_url}`。", "",
              "| action | key | 出現次數 | 值（遮蔽） |", "|---|---|---:|---|"]
    for name, u in sorted(inv["used"].items()):
        for key, n in sorted(u["keys"].items()):
            lines.append(f"| {name} | {key} | {n} | {_md(u['sample'].get(key, '（空）'))} |")

    for title, actions in (("新主機", dst_actions), ("舊主機", inv["src_actions"])):
        lines += ["", f"## {title}可用的 alert action（非內建）", "",
                  "| action | app | 名稱 | 參數 key |", "|---|---|---|---|"]
        for name, a in sorted(actions.items()):
            lines.append(f"| {name} | {a['app']} | {_md(a['label'])} | {_md(', '.join(a['params']))} |")
        if not actions:
            lines.append("| - | - | - | - |")
    return "\n".join(lines) + "\n"
