"""列出舊主機 alert 用某個 action 送到哪些頻道（只做 GET），並產生 action-map 草稿。

用途：mattermost 每個頻道在新主機要用不同的 incoming webhook，
先列出舊 alert 的 param.channel 有哪些值、各有哪些 alert，再由使用者填上 webhook 名稱。
"""

from __future__ import annotations

import json
from collections import defaultdict

from .apps import _md
from .client import SplunkClient
from .records import to_bool

# 新主機手動重建的 alert 用的 Better Webhook body 格式（來自 diff-alert 比對結果）
BODY_TEMPLATE = (
    '{\n'
    '  "username": "Splunk Alert",\n'
    '  "icon_url": "https://lh3.googleusercontent.com/-4Lhp8AoYN2M/Xd9amnkmdbI/AAAAAAAADSg/'
    'PJom9-OESvgzNar7OYLjHImzVvyTzwIsQCLcBGAsYHQ/h120/Bird.png",\n'
    '  "text": {param.message|json}\n'
    '}'
)


def collect(src: SplunkClient, action: str = "mattermost", param: str = "param.channel") -> dict[str, list[dict]]:
    """參數值 → 使用它的自訂 alert 清單（只看啟用了該 action 的 alert）。"""
    groups: dict[str, list[dict]] = defaultdict(list)
    for e in src.list_entries(src.ns("configs/conf-savedsearches")):
        acl = e.get("acl") or {}
        if not acl.get("removable"):
            continue
        c = e.get("content") or {}
        if not to_bool(c.get(f"action.{action}", False)):
            continue
        groups[str(c.get(f"action.{action}.{param}", ""))].append({
            "name": e["name"], "app": acl.get("app", ""), "owner": acl.get("owner", ""),
            "disabled": to_bool(c.get("disabled", False)),
        })
    return {k: sorted(v, key=lambda a: a["name"]) for k, v in sorted(groups.items(), key=lambda kv: -len(kv[1]))}


def render(groups: dict[str, list[dict]], action: str, param: str) -> str:
    total = sum(len(v) for v in groups.values())
    lines = [
        f"# `{action}` alert 的 `{param}` 清單",
        "",
        f"舊主機共 {total} 個自訂 alert 啟用 `{action}`，分送到 {len(groups)} 個不同的 `{param}`。",
        "",
        ("下一步：打開同時產生的 `action-map.draft-*.json`，在每個 routes 的 `hook` 填上"
         " webhook 名稱（例如 `Security-Alert`），另存成 `action-map.json`，再執行 transform。"),
        "",
    ]
    for value, alerts in groups.items():
        lines += [f"## `{_md(value) or '（空：使用 app 全域預設）'}`（{len(alerts)} 個 alert）", "",
                  "| alert | app | owner | 狀態 |", "|---|---|---|---|"]
        lines += [f"| {_md(a['name'])} | {a['app']} | {a['owner']} | {'停用' if a['disabled'] else '啟用'} |"
                  for a in alerts]
        lines.append("")
    return "\n".join(lines)


def draft_action_map(groups: dict[str, list[dict]], action: str, param: str,
                     hooks_file: str = "mattermost-incoming-webhooks/webhooks.json") -> dict:
    routes = {value: {"hook": "", "_alerts": [a["name"] for a in alerts]} for value, alerts in groups.items()}
    return {
        "_comment": "在每個 routes 的 hook 填上 webhooks.json 裡的 webhook 名稱，另存成 action-map.json。"
                    "_alerts 只是參考，不影響結果。hooks_file 路徑相對於 action-map.json 所在資料夾。",
        action: {
            "to": "better_webhook",
            "route_by": param,
            "hooks_file": hooks_file,
            "routes": routes,
            "params": {
                "param.url": "{route.url}",
                "param.body_format": BODY_TEMPLATE,
                "param.flatten_mv": "0",
            },
        },
    }


def dump(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
