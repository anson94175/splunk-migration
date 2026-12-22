"""LDAP / SAML 驗證設定。

- 自動偵測：讀 authentication.conf 的 [authentication] authType / authSettings。
- LDAP：搬 strategy（authentication/providers/LDAP）與 roleMap_<strategy>；
  bind 密碼無法匯出，從 .env 的 LDAP_BIND_PASSWORD_<STRATEGY> 或 LDAP_BIND_PASSWORD 讀取，
  沒提供就略過該 strategy 並列入人工項目。全部 strategy 都成功才會切換 authType。
- SAML：IdP 端的 ACS URL 會隨新主機改變，只列入報告，由人工設定。
"""

from __future__ import annotations

from pathlib import Path

from ..client import SplunkClient, SplunkError
from ..config import ldap_bind_password
from ..results import Results
from ..store import read_json, write_json
from ..transform import strip_meta

CONF = "configs/conf-authentication"
LDAP_PROVIDER = "authentication/providers/LDAP"
SECRET_KEYS = {"bindDNpassword"}


def export(src: SplunkClient, raw: Path) -> int:
    entries = src.list_entries(src.ns(CONF, "nobody", "system"))
    write_json(raw / "authentication.json", entries)
    return len(entries)


def transform(raw: Path, conv: Path) -> dict:
    entries = read_json(raw / "authentication.json", []) or []
    stanzas = {e["name"]: strip_meta(e.get("content") or {}) for e in entries}
    main = stanzas.get("authentication", {})
    auth_type = str(main.get("authType", "Splunk"))
    settings = [s.strip() for s in str(main.get("authSettings", "")).split(",") if s.strip()]
    result = {"auth_type": auth_type, "strategies": [], "manual": []}

    if auth_type == "LDAP":
        for s in settings:
            content = {k: v for k, v in stanzas.get(s, {}).items() if k not in SECRET_KEYS}
            result["strategies"].append(
                {"name": s, "content": content, "role_map": stanzas.get(f"roleMap_{s}", {})}
            )
    elif auth_type == "SAML":
        result["manual"].append(
            "來源使用 SAML 登入：IdP 端的 ACS URL / Entity ID 會隨新主機改變，請在 Splunk Web 與 IdP 手動設定"
        )
    write_json(conv / "auth.json", result)
    return {"auth_type": auth_type, "strategies": len(result["strategies"])}


def import_(dst: SplunkClient, run_dir: Path, res: Results, *, apply: bool, overwrite: bool) -> None:
    data = read_json(run_dir / "converted" / "auth.json") or {}
    for m in data.get("manual", []):
        res.add("auth", data.get("auth_type", ""), "manual", m)
    if data.get("auth_type") != "LDAP":
        return

    schema = _new_fields(dst)
    ok: list[str] = []
    for s in data["strategies"]:
        name = s["name"]
        password = ldap_bind_password(name)
        if not password:
            res.add("auth", name, "manual", "缺少 LDAP bind 密碼（.env 的 LDAP_BIND_PASSWORD_<STRATEGY>），略過此 strategy")
            continue
        payload = {k: v for k, v in s["content"].items() if schema is None or k in schema}
        dropped = sorted(set(s["content"]) - set(payload))
        payload["bindDNpassword"] = password
        exists = dst.exists(dst.svc(LDAP_PROVIDER, name))
        try:
            if exists and not overwrite:
                res.add("auth", name, "skipped_exists")
                ok.append(name)
                continue
            if apply:
                if exists:
                    dst.post(dst.svc(LDAP_PROVIDER, name), payload)
                else:
                    dst.post(dst.svc(LDAP_PROVIDER), {"name": name, **payload})
                _upsert_conf(dst, f"roleMap_{name}", s["role_map"])
            res.add("auth", name, ("updated" if exists else "created") if apply else "planned_" + ("update" if exists else "create"),
                    f"roleMap {len(s['role_map'])} 筆", dropped)
            ok.append(name)
        except SplunkError as e:
            res.add("auth", name, "error", str(e))

    if ok and len(ok) == len(data["strategies"]):
        if apply:
            try:
                _upsert_conf(dst, "authentication", {"authType": "LDAP", "authSettings": ",".join(ok)})
                res.add("auth", "authentication", "updated", "authType=LDAP")
            except SplunkError as e:
                res.add("auth", "authentication", "error", str(e))
        else:
            res.add("auth", "authentication", "planned_update", "authType=LDAP")
    elif data["strategies"]:
        res.add("auth", "authentication", "manual", "部分 LDAP strategy 未完成，未切換 authType，請補齊後重跑")


def _new_fields(dst: SplunkClient) -> set[str] | None:
    try:
        entry = dst.list_entries(dst.svc(LDAP_PROVIDER, "_new"))[0]
        f = entry.get("fields") or {}
        return set(f.get("required", [])) | set(f.get("optional", []))
    except (SplunkError, IndexError):
        return None


def _upsert_conf(dst: SplunkClient, stanza: str, content: dict) -> None:
    if not content:
        return
    path = dst.ns(CONF, "nobody", "system", stanza)
    if dst.exists(path):
        dst.post(path, content)
    else:
        dst.post(dst.ns(CONF, "nobody", "system"), {"name": stanza, **content})
