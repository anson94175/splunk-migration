"""alert action 對照改寫（例如 mattermost → Better Webhook）。

對照檔（JSON）格式：
{
  "<來源 action 名>": {
    "to": "<目標 action 名>",
    "params": {"param.<目標參數>": "<樣板>", ...}
  }
}

樣板裡的 `{param.xxx}` 會代入來源 alert 的 `action.<來源>.param.xxx`；
寫成 `{param.xxx|json}` 時，以 JSON 字串（含引號、跳脫）代入。
樣板沒有任何佔位符時就是固定值（例如 webhook URL 原本設在 app 的全域設定，不在 alert 裡）。

依頻道分送（每個頻道一個 incoming webhook）：
  "route_by": "param.channel",          # 用舊 alert 的哪個參數挑路由
  "hooks_file": "mattermost-incoming-webhooks/webhooks.json",  # 相對於對照檔所在資料夾
  "routes": {
    "<舊 alert 的 param.channel 值>": {"hook": "<webhooks.json 裡的 webhook 名稱>"},
    "<另一個值>": {"url": "https://.../hooks/xxx"},   # 也可以直接寫 URL
    "*": {"hook": "..."}                              # 選填：沒列到的值都走這裡
  }
路由裡的欄位以 `{route.xxx}` 代入樣板；寫 hook 時會自動補上 `route.url`。
找不到路由的 alert 保留原設定並列為人工項目。

不搬移某個 action：
  "slack": {"drop": true, "keep_alerts": ["<要保留的 alert 名稱>"]}
drop 一律先處理，所以可以同時把另一個 action 改寫成同名的新設定（例如 slack_webhook_alert → slack），
舊的 slack 參數不會混進來。移除後完全沒有通知的 alert 會列為人工項目。

來源 action 在 alert 裡是停用狀態時不改寫，但會移除它的參數，避免舊 token 被帶到新主機。
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .config import ConfigError
from .records import to_bool

NOT_NOTIFICATION = {"summary_index", "populate_lookup", "lookup", "logevent"}  # 只寫資料，不會通知人

PLACEHOLDER = re.compile(r"\{([A-Za-z0-9_.]+)(\|json)?\}")


def load_action_map(path: Path) -> dict | None:
    """讀取對照檔；檔案不存在時回傳 None（不改寫）。"""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path} 不是合法的 JSON：{e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path} 最外層必須是物件")
    for src, spec in data.items():
        if src.startswith("_"):  # 以 _ 開頭的 key 當作註解
            continue
        if isinstance(spec, dict) and spec.get("drop") is True:
            keep = spec.get("keep_alerts", [])
            if not isinstance(keep, list) or not all(isinstance(n, str) for n in keep) or "to" in spec:
                raise ConfigError(f"{path}：`{src}` 設定 drop 時不能有 to，keep_alerts 必須是 alert 名稱清單")
            continue
        if not isinstance(spec, dict) or not isinstance(spec.get("to"), str) or not spec["to"]:
            raise ConfigError(f"{path}：`{src}` 必須有字串欄位 to")
        params = spec.get("params", {})
        if not isinstance(params, dict) or not all(isinstance(v, str) for v in params.values()):
            raise ConfigError(f"{path}：`{src}`.params 必須是「參數名 → 字串樣板」")
        if "routes" in spec or "route_by" in spec:
            _load_routes(path, src, spec)
    return {k: v for k, v in data.items() if not k.startswith("_")}


def load_hooks(path: Path) -> dict[str, str]:
    """webhooks.json：{"_base": "https://host/hooks/", "webhooks": [{"name", "id"}, ...]} → 名稱（小寫）→ URL。"""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as e:
        raise ConfigError(f"讀不到 webhook 清單 {path}：{e}") from e
    base = data.get("_base", "") if isinstance(data, dict) else ""
    hooks = data.get("webhooks") if isinstance(data, dict) else None
    if not isinstance(base, str) or not isinstance(hooks, list):
        raise ConfigError(f"{path} 格式不對：需要 _base 與 webhooks 清單")
    out = {}
    for h in hooks:
        if not isinstance(h, dict) or not h.get("name") or not h.get("id"):
            raise ConfigError(f"{path}：每個 webhook 都要有 name 與 id")
        out[str(h["name"]).lower()] = base + str(h["id"])
    return out


def _load_routes(path: Path, src: str, spec: dict) -> None:
    """驗證 routes，並把 hook 名稱換成 URL（就地寫回 spec）。"""
    route_by, routes = spec.get("route_by"), spec.get("routes")
    if not isinstance(route_by, str) or not route_by or not isinstance(routes, dict):
        raise ConfigError(f"{path}：`{src}` 用依頻道分送時，route_by（字串）與 routes（物件）都要有")
    hooks = None
    for key, route in list(routes.items()):
        if key.startswith("_"):
            del routes[key]
            continue
        if not isinstance(route, dict) or not all(
                isinstance(v, str) for k, v in route.items() if not k.startswith("_")):
            raise ConfigError(f"{path}：`{src}`.routes.`{key}` 必須是「欄位 → 字串」")
        if "hook" not in route:
            continue
        if not route["hook"]:
            raise ConfigError(f"{path}：`{src}`.routes.`{key}` 還沒填 hook 名稱")
        if hooks is None:
            if not spec.get("hooks_file"):
                raise ConfigError(f"{path}：`{src}` 的路由用了 hook 名稱，需要設定 hooks_file")
            hooks = load_hooks((path.parent / spec["hooks_file"]).resolve())
        url = hooks.get(route["hook"].lower())
        if url is None:
            raise ConfigError(f"{path}：`{src}`.routes.`{key}` 的 hook `{route['hook']}` 不在 webhook 清單裡")
        route.setdefault("url", url)


def target_actions(action_map: dict | None) -> set[str]:
    return {spec["to"] for spec in (action_map or {}).values() if "to" in spec}


class MissingParam(KeyError):
    pass


def render(template: str, values: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        key, as_json = m.group(1), m.group(2)
        if key not in values:
            raise MissingParam(key)
        value = str(values[key])
        return json.dumps(value, ensure_ascii=False) if as_json else value

    return PLACEHOLDER.sub(sub, template)


def _drop_actions(rec: dict, action_map: dict) -> None:
    c = rec["content"]
    dropped = False
    for src, spec in action_map.items():
        if not spec.get("drop") or rec.get("name") in spec.get("keep_alerts", []):
            continue
        names = [a.strip() for a in str(c.get("actions", "")).split(",") if a.strip()]
        enabled = to_bool(c.get(f"action.{src}", src in names))
        for k in [k for k in c if k == f"action.{src}" or k.startswith(f"action.{src}.")]:
            del c[k]
        if src in names:
            c["actions"] = ",".join(a for a in names if a != src)
        if enabled:
            dropped = True
            rec["warnings"].append(f"alert action `{src}` 依對照檔不搬移")
            rec.setdefault("action_rewrites", []).append({"from": src, "to": "", "route": "不搬移", "ok": True})
    if dropped:
        remaining = {m.group(1) for k, v in c.items() if (m := re.fullmatch(r"action\.([^.]+)", k)) and to_bool(v)}
        if not remaining - NOT_NOTIFICATION:
            rec["manual"].append("移除 alert action 後沒有任何通知，請指定新的通知方式")


def apply_action_map(rec: dict, action_map: dict | None) -> None:
    """就地改寫一筆 savedsearch 紀錄。"""
    if not action_map:
        return
    _drop_actions(rec, action_map)
    c = rec["content"]
    for src, spec in action_map.items():
        if spec.get("drop"):
            continue
        prefix = f"action.{src}."
        src_keys = [k for k in c if k == f"action.{src}" or k.startswith(prefix)]
        names = [a.strip() for a in str(c.get("actions", "")).split(",") if a.strip()]
        if not to_bool(c.get(f"action.{src}", src in names)):
            if src_keys:
                for k in src_keys:
                    del c[k]
                if src in names:
                    c["actions"] = ",".join(a for a in names if a != src)
                rec["warnings"].append(f"alert action `{src}` 在這個 alert 是停用狀態，不搬移它的參數")
            continue
        values = {k[len(prefix):]: v for k, v in c.items() if k.startswith(prefix)}
        to = spec["to"]
        via = ""
        outcome = {"from": src, "to": to, "route": "", "ok": False}
        rec.setdefault("action_rewrites", []).append(outcome)
        if spec.get("route_by"):
            key = str(values.get(spec["route_by"], ""))
            route = spec["routes"].get(key) or spec["routes"].get("*")
            if route is None:
                rec["manual"].append(f"alert action `{src}` 無法改寫為 `{to}`："
                                     f"{spec['route_by']} = `{key}` 沒有對照的路由，保留原設定")
                continue
            values.update({f"route.{k}": v for k, v in route.items() if not k.startswith("_")})
            outcome["route"] = route.get("hook") or "指定 URL"
            via = f"（{spec['route_by']} = `{key}` → {outcome['route']}）"
        try:
            new_params = {f"action.{to}.{k}": render(t, values) for k, t in spec.get("params", {}).items()}
        except MissingParam as e:
            rec["manual"].append(f"alert action `{src}` 無法改寫為 `{to}`：alert 裡沒有 `{e.args[0]}`，保留原設定")
            continue
        for k in src_keys:
            del c[k]
        c[f"action.{to}"] = "1"
        c.update(new_params)
        if "actions" in c:
            names = [to if a == src else a for a in names]
            c["actions"] = ",".join(dict.fromkeys(names))
        outcome["ok"] = True
        rec["warnings"].append(f"alert action `{src}` 已改寫為 `{to}`{via}")
