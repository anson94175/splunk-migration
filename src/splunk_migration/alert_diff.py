"""比對同名 saved search / alert 在新舊主機的設定（兩邊都只做 GET）。

URL、token、密碼這類值會遮蔽，但「相同 / 不同」是用原始值判斷。
"""

from __future__ import annotations

import re

from .apps import mask
from .client import SplunkClient, SplunkError

SECRET_KEY = re.compile(r"url|webhook|token|password|secret|oauth|credential|auth|header", re.IGNORECASE)
SECRET_VALUE = re.compile(r"^\s*(bearer|basic|splunk|token)\s+\S+", re.IGNORECASE)  # 驗證標頭


def fetch(client: SplunkClient, name: str) -> list[dict]:
    try:
        return client.list_entries(client.ns("saved/searches", name=name))
    except SplunkError as e:
        if e.status == 404:
            return []
        raise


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
    return text if text else "（空）"


def _where(entry: dict) -> str:
    acl = entry.get("acl") or {}
    return f"app={acl.get('app', '')} owner={acl.get('owner', '')} sharing={acl.get('sharing', '')}"


def _md(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", "↵")


def compare(old: dict, new: dict) -> list[tuple[str, object, object]]:
    """回傳 (key, 舊值, 新值)，只列不同的 key；一邊沒有的 key 以 None 表示。"""
    a, b = _content(old), _content(new)
    out = []
    for k in sorted(set(a) | set(b)):
        va, vb = a.get(k), b.get(k)
        if str(va) != str(vb):
            out.append((k, va, vb))
    return out


def render(name: str, olds: list[dict], news: list[dict]) -> str:
    lines = [f"# Alert 比對：{name}", ""]
    if not olds or not news:
        lines.append(f"- 舊主機：{'找到 ' + str(len(olds)) + ' 筆' if olds else '找不到'}")
        lines.append(f"- 新主機：{'找到 ' + str(len(news)) + ' 筆' if news else '找不到'}")
        return "\n".join(lines) + "\n"
    old, new = olds[0], news[0]
    if len(olds) > 1 or len(news) > 1:
        lines += [f"> 有多筆同名物件（舊 {len(olds)}、新 {len(news)}），以下比對第一筆。", ""]
    diffs = compare(old, new)
    same = len(set(_content(old)) & set(_content(new))) - sum(1 for _, a, b in diffs if a is not None and b is not None)
    lines += [f"- 舊主機：{_where(old)}", f"- 新主機：{_where(new)}",
              f"- 相同的設定 {same} 項，不同 {len(diffs)} 項（URL / token 類的值已遮蔽，但比對用原始值）", "",
              "| 設定 | 舊主機 | 新主機 |", "|---|---|---|"]
    lines += [f"| {_md(k)} | {_md(_show(k, a))} | {_md(_show(k, b))} |" for k, a, b in diffs] or ["| - | 完全相同 | |"]
    return "\n".join(lines) + "\n"
