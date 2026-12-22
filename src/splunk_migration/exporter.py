"""階段 1：從舊主機（唯讀）匯出所有設定。"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from .catalog import KINDS
from .client import SplunkClient, SplunkError
from .handlers import auth, kvstore, lookups, users
from .store import write_json


def _defaults_from(entries: list[dict]) -> dict | None:
    """conf 類別的 [default] stanza（優先取 system app 的），用來去除未自訂的繼承值。"""
    candidates = [e for e in entries if e.get("name") == "default"]
    if not candidates:
        return None
    candidates.sort(key=lambda e: 0 if (e.get("acl") or {}).get("app") == "system" else 1)
    return candidates[0].get("content") or {}


def export_all(src: SplunkClient, run_dir: Path, log: Callable[[str], None] = print) -> dict:
    raw = run_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    errors: dict[str, str] = {}
    counts: dict[str, int] = {}

    write_json(raw / "_meta.json", {
        "source_url": src.base_url,
        "source_version": src.version,
        "source_server": src.server_name,
        "exported_at": datetime.now().isoformat(timespec="seconds"),
    })

    apps = src.list_entries(src.svc("apps/local"))
    write_json(raw / "apps.json", apps)
    counts["apps"] = len(apps)

    for kind in KINDS:
        path = src.svc(kind.endpoint) if kind.style == "global" else src.ns(kind.endpoint)
        try:
            entries = src.list_entries(path, kind.list_params)
        except SplunkError as e:
            errors[kind.name] = str(e)
            log(f"  ! {kind.name}: {e}")
            continue
        write_json(raw / f"{kind.name}.json", entries)
        if kind.style == "conf":
            defaults = _defaults_from(entries)
            if defaults is not None:
                write_json(raw / "_defaults" / f"{kind.name}.json", defaults)
        counts[kind.name] = len(entries)
        log(f"  {kind.name}: {len(entries)}")

    for name, fn in (("users", users.export), ("auth", auth.export),
                     ("lookups", lookups.export), ("kvstore_data", kvstore.export)):
        try:
            counts[name] = fn(src, raw)
            log(f"  {name}: {counts[name]}")
        except SplunkError as e:
            errors[name] = str(e)
            log(f"  ! {name}: {e}")

    write_json(raw / "_errors.json", errors)
    write_json(raw / "_counts.json", counts)
    return {"counts": counts, "errors": errors}
