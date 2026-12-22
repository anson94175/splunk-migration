"""還原物件的擁有者、分享範圍與讀寫權限。"""

from __future__ import annotations

from .client import SplunkClient
from .records import ns_owner


def acl_payload(rec: dict) -> dict:
    data = {"sharing": rec["sharing"], "owner": rec["owner"]}
    if rec["sharing"] != "user":
        perms = rec.get("perms") or {}
        for mode in ("read", "write"):
            vals = perms.get(mode)
            if vals:
                data[f"perms.{mode}"] = ",".join(vals) if isinstance(vals, list) else str(vals)
    return data


def apply_acl(dst: SplunkClient, endpoint: str, rec: dict) -> None:
    path = dst.ns(endpoint, ns_owner(rec), rec["app"], rec["name"]) + "/acl"
    dst.post(path, acl_payload(rec))
