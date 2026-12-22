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
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .config import ConfigError
from .records import to_bool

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
        if not isinstance(spec, dict) or not isinstance(spec.get("to"), str) or not spec["to"]:
            raise ConfigError(f"{path}：`{src}` 必須有字串欄位 to")
        params = spec.get("params", {})
        if not isinstance(params, dict) or not all(isinstance(v, str) for v in params.values()):
            raise ConfigError(f"{path}：`{src}`.params 必須是「參數名 → 字串樣板」")
    return {k: v for k, v in data.items() if not k.startswith("_")}


def target_actions(action_map: dict | None) -> set[str]:
    return {spec["to"] for spec in (action_map or {}).values()}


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


def apply_action_map(rec: dict, action_map: dict | None) -> None:
    """就地改寫一筆 savedsearch 紀錄。"""
    if not action_map:
        return
    c = rec["content"]
    for src, spec in action_map.items():
        if not to_bool(c.get(f"action.{src}", False)):
            continue
        prefix = f"action.{src}."
        values = {k[len(prefix):]: v for k, v in c.items() if k.startswith(prefix)}
        to = spec["to"]
        try:
            new_params = {f"action.{to}.{k}": render(t, values) for k, t in spec.get("params", {}).items()}
        except MissingParam as e:
            rec["manual"].append(f"alert action `{src}` 無法改寫為 `{to}`：alert 裡沒有 `{e.args[0]}`，保留原設定")
            continue
        for k in [k for k in c if k == f"action.{src}" or k.startswith(prefix)]:
            del c[k]
        c[f"action.{to}"] = "1"
        c.update(new_params)
        if "actions" in c:
            names = [a.strip() for a in str(c["actions"]).split(",") if a.strip()]
            names = [to if a == src else a for a in names]
            c["actions"] = ",".join(dict.fromkeys(names))
        rec["warnings"].append(f"alert action `{src}` 已改寫為 `{to}`")
