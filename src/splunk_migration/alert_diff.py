"""比對同名 saved search / alert 在新舊主機的設定（兩邊都只做 GET）。

- 先列出兩台主機上名稱相似的候選（名稱以 JSON 字串顯示，看得出空白、全形字元），避免比錯物件。
- 名稱完全相同的有多筆時，可用 app / owner 指定；也可以直接指定新主機那一筆的名稱。
- URL、token、驗證標頭這類值會遮蔽，但「相同 / 不同」是用原始值判斷。
"""

from __future__ import annotations

import json
import re
import unicodedata

from .apps import mask
from .client import SplunkClient

SECRET_KEY = re.compile(r"url|webhook|token|password|secret|oauth|credential|auth|header", re.IGNORECASE)
SECRET_VALUE = re.compile(r"^\s*(bearer|basic|splunk|token)\s+\S+", re.IGNORECASE)  # 驗證標頭


def _norm(text: str) -> str:
    """寬鬆比對用：全形轉半形、去空白、轉小寫。"""
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", text)).lower()


def list_all(client: SplunkClient) -> list[dict]:
    return client.list_entries(client.ns("saved/searches"))


def candidates(entries: list[dict], name: str) -> list[dict]:
    """名稱寬鬆相同，或一方包含另一方的物件。"""
    key = _norm(name)
    return [e for e in entries if key and (key in _norm(e["name"]) or _norm(e["name"]) in key)]


def pick(entries: list[dict], name: str, *, app: str | None = None, owner: str | None = None) -> list[dict]:
    """名稱完全相同（可再以 app / owner 篩選）的物件。"""
    out = [e for e in entries if e["name"] == name]
    if app:
        out = [e for e in out if (e.get("acl") or {}).get("app") == app]
    if owner:
        out = [e for e in out if (e.get("acl") or {}).get("owner") == owner]
    return out


def _content(entry: dict) -> dict:
    return {k: v for k, v in (entry.get("content") or {}).items() if not k.startswith("eai:")}


def _show(key: str, value: object) -> str:
    if value is None:
        return "（沒有）"
    text = str(value)
    if text.strip().lower() in {"", "0", "1", "true", "false"}:  # 開關值不用遮
        return text if text else "（空）"
    if SECRET_VALUE.match(text) or SECRET_KEY.search(key.rsplit(".", 1)[-1]):  # key 只看最後一段，例如 param.url
        return mask(text)
    return text


def _acl(entry: dict) -> dict:
    return entry.get("acl") or {}


def _md(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", "↵")


def _label(entry: dict) -> str:
    a = _acl(entry)
    return f"{json.dumps(entry['name'], ensure_ascii=False)}（app={a.get('app', '')} owner={a.get('owner', '')}）"


def compare(old: dict, new: dict) -> list[tuple[str, object, object]]:
    """回傳 (key, 舊值, 新值)，只列不同的 key；一邊沒有的 key 以 None 表示。"""
    a, b = _content(old), _content(new)
    out = []
    for k in sorted(set(a) | set(b)):
        va, vb = a.get(k), b.get(k)
        if str(va) != str(vb):
            out.append((k, va, vb))
    return out


def _candidate_table(title: str, items: list[dict]) -> list[str]:
    lines = ["", f"## {title}名稱相似的 alert（{len(items)}）", "",
             "| 名稱（JSON 字串） | 字數 | app | owner | sharing | 停用 | 排程 |", "|---|---:|---|---|---|---|---|"]
    for e in items:
        a, c = _acl(e), e.get("content") or {}
        lines.append(f"| `{_md(json.dumps(e['name'], ensure_ascii=False))}` | {len(e['name'])} | {a.get('app', '')} | "
                     f"{a.get('owner', '')} | {a.get('sharing', '')} | {_md(c.get('disabled', ''))} | "
                     f"{_md(c.get('cron_schedule', ''))} |")
    if not items:
        lines.append("| （找不到） | | | | | | |")
    return lines


def render(name: str, src_all: list[dict], dst_all: list[dict], *, dst_name: str | None = None,
           app: str | None = None, src_owner: str | None = None, dst_owner: str | None = None) -> tuple[str, int | None]:
    """回傳 (Markdown, 差異數)；沒能唯一選定兩邊時差異數為 None。"""
    olds = pick(src_all, name, app=app, owner=src_owner)
    news = pick(dst_all, dst_name or name, app=app, owner=dst_owner)
    lines = [f"# Alert 比對：{name}"]
    lines += _candidate_table("舊主機", candidates(src_all, name))
    lines += _candidate_table("新主機", candidates(dst_all, dst_name or name))
    lines += ["", "## 比對結果", ""]
    if len(olds) != 1 or len(news) != 1:
        lines.append(f"無法唯一選定要比對的物件：舊主機符合 {len(olds)} 筆、新主機符合 {len(news)} 筆。")
        lines.append("請依上面的候選清單，用 `--dst-name`、`--app`、`--src-owner`、`--dst-owner` 指定。")
        return "\n".join(lines) + "\n", None
    old, new = olds[0], news[0]
    diffs = compare(old, new)
    same = len(set(_content(old)) & set(_content(new))) - sum(1 for _, a, b in diffs if a is not None and b is not None)
    lines += [f"- 舊主機：{_label(old)} sharing={_acl(old).get('sharing', '')}",
              f"- 新主機：{_label(new)} sharing={_acl(new).get('sharing', '')}",
              f"- 相同的設定 {same} 項，不同 {len(diffs)} 項（URL / token / 驗證標頭的值已遮蔽，但比對用原始值）", "",
              "| 設定 | 舊主機 | 新主機 |", "|---|---|---|"]
    lines += [f"| {_md(k)} | {_md(_show(k, a))} | {_md(_show(k, b))} |" for k, a, b in diffs] or ["| - | 完全相同 | |"]
    return "\n".join(lines) + "\n", len(diffs)
