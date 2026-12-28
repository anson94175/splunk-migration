"""用 Mattermost API 查出草稿裡 channel ID 的頻道名稱，並自動對上 incoming webhook（只送 GET）。

在開發機執行（工作機不用連 Mattermost）：
  uv run splunk-migrate mm-resolve --draft data/action-map.draft-<時間>.json

API（docs.mattermost.com/api/reference）：
- GET /api/v4/channels/{id}：需要 read_channel
- GET /api/v4/teams/{id}：需要 view_team
- GET /api/v4/hooks/incoming：需要 manage_webhooks；page / per_page（上限 200）
token 只放在記憶體中的標頭，不寫進任何輸出；輸出也不含 webhook URL。
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from urllib.parse import quote, urlencode

from .apps import _md
from .config import ConfigError
from .transport import URL, Request, Transport, UrllibTransport

PER_PAGE = 200


class MattermostError(RuntimeError):
    def __init__(self, status: int, path: str):
        hint = {401: "token 無效或已撤銷", 403: "權限不足", 404: "找不到"}.get(status, "")
        super().__init__(f"Mattermost HTTP {status} {path}" + (f"（{hint}）" if hint else ""))
        self.status = status


class MattermostClient:
    """只有 GET；刻意不提供任何寫入方法。"""

    def __init__(self, base_url: str, token: str, *, proxy: str | None = None,
                 transport: Transport | None = None, timeout: float = 30.0):
        if not base_url or not token:
            raise ConfigError("需要 MM_URL 與 MM_TOKEN（寫在開發機的 .env）")
        self.base_url = base_url.rstrip("/")
        token = token.strip()
        if token.lower().startswith("bearer "):  # 直接貼了舊 alert 的 header 值
            token = token[7:].strip()
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
                         "User-Agent": "splunk-migration"}
        self._transport: Transport = transport or UrllibTransport(True, timeout, proxy=proxy)

    def get_json(self, path: str, params: dict | None = None):
        url = f"{self.base_url}/api/v4{path}" + (f"?{urlencode(params)}" if params else "")
        r = self._transport.send(Request("GET", URL(url), dict(self._headers)))
        if r.status_code != 200:
            raise MattermostError(r.status_code, path)
        return r.json()


def channel_info(client: MattermostClient, channel_id: str, team_cache: dict[str, str]) -> dict:
    try:
        ch = client.get_json(f"/channels/{quote(channel_id, safe='')}")
    except MattermostError as e:
        if e.status == 401:
            raise
        return {"id": channel_id, "error": {403: "沒有權限", 404: "找不到"}.get(e.status, f"HTTP {e.status}")}
    team_id = ch.get("team_id", "")
    if team_id and team_id not in team_cache:
        try:
            team_cache[team_id] = client.get_json(f"/teams/{quote(team_id, safe='')}").get("display_name", "")
        except MattermostError as e:
            if e.status == 401:
                raise
            team_cache[team_id] = ""
    return {"id": channel_id, "name": ch.get("name", ""), "display_name": ch.get("display_name", ""),
            "type": ch.get("type", ""), "team_id": team_id, "team_name": team_cache.get(team_id, "")}


def incoming_hooks(client: MattermostClient) -> list[dict] | None:
    """全部 incoming webhook；權限不足（403）時回傳 None。"""
    out: list[dict] = []
    page = 0
    while True:
        try:
            batch = client.get_json("/hooks/incoming", {"page": page, "per_page": PER_PAGE})
        except MattermostError as e:
            if e.status == 403:
                return None
            raise
        out += [{"id": h.get("id", ""), "channel_id": h.get("channel_id", ""),
                 "display_name": h.get("display_name", ""), "team_id": h.get("team_id", "")} for h in batch or []]
        if not batch or len(batch) < PER_PAGE:
            return out
        page += 1


def local_hook_names(path: Path | None) -> dict[str, str]:
    """webhooks.json 的 hook id → 名稱；檔案不存在時回傳空 dict。"""
    if not path or not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    return {str(h.get("id")): str(h.get("name")) for h in data.get("webhooks", []) if h.get("id")}


def _label(info: dict) -> str:
    if "error" in info:
        return f"（{info['error']}）"
    team = f"{info['team_name']} / " if info.get("team_name") else ""
    return f"{team}{info['display_name']} ({info['name']})"


def resolve(draft: dict, client: MattermostClient, local_names: dict[str, str] | None = None,
            action: str = "mattermost") -> tuple[dict, str]:
    local_names = local_names or {}
    out = copy.deepcopy(draft)
    if action not in out or not isinstance(out[action].get("routes"), dict):
        raise ConfigError(f"草稿裡沒有 `{action}`.routes")
    routes: dict = out[action]["routes"]

    hooks = incoming_hooks(client)
    by_channel: dict[str, list[dict]] = {}
    for h in hooks or []:
        by_channel.setdefault(h["channel_id"], []).append(h)

    def hook_name(h: dict) -> str:
        return local_names.get(h["id"]) or h["display_name"] or h["id"]

    team_cache: dict[str, str] = {}
    rows = []
    for channel_id, route in routes.items():
        if channel_id.startswith("_") or channel_id == "*" or not isinstance(route, dict):
            continue
        info = channel_info(client, channel_id, team_cache)
        route["_channel"] = _label(info)
        matches = by_channel.get(channel_id, [])
        known = [h for h in matches if h["id"] in local_names]
        if len(matches) > 1 and len(known) == 1:  # 不在 webhooks.json 的（例如測試用）視為忽略
            matches = known
        alerts = len(route.get("_alerts", []))
        if route.get("hook"):
            status = "已填，未變更"
        elif hooks is None:
            status = "無法讀 webhook 清單（權限不足），請手動填 hook"
        elif len(matches) == 1:
            route["hook"] = hook_name(matches[0])
            status = "已自動填入"
            if matches[0]["id"] not in local_names:
                status += "；**webhooks.json 沒有這個 hook，請補上**"
        elif not matches:
            status = "這個頻道還沒有 incoming webhook，需要先在 Mattermost 建立"
        else:
            route["_candidates"] = [hook_name(h) for h in matches]
            status = f"有 {len(matches)} 個 webhook，請從 _candidates 挑一個填入 hook"
        rows.append(f"| `{channel_id}` | {_md(route['_channel'])} | {alerts} | {_md(route.get('hook', '')) or '—'} "
                    f"| {status} |")

    filled = sum(1 for k, r in routes.items() if isinstance(r, dict) and r.get("hook") and not k.startswith("_"))
    total = len(rows)
    md = [
        "# Mattermost 頻道與 incoming webhook 對照",
        "",
        f"共 {total} 個頻道，已有 hook 的 {filled} 個。"
        + ("" if hooks is not None else " token 沒有 manage_webhooks 權限，無法自動填入 hook。"),
        "",
        "全部填好後，把產出的 JSON 另存成 `action-map.json`，帶回工作機的資料資料夾再執行 transform。",
        "",
        "| channel ID | team / 頻道 | alert 數 | hook | 狀態 |",
        "|---|---|---|---|---|",
        *rows,
        "",
    ]
    return out, "\n".join(md)
