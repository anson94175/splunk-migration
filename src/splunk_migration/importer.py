"""階段 3：把轉換後的紀錄匯入新主機。

- 預設 dry-run：只對目標端做 GET，列出預計動作；加 apply=True 才寫入。
- 已存在的物件預設略過；overwrite=True 時以舊主機為準覆蓋：新主機自行改過、舊主機沒有自訂的欄位會還原成預設值，
  而且在第一次寫入前先備份新主機的原內容。
- 新主機上已啟用的 input 維持啟用，避免中斷資料接收；alert 一律停用，等 cutover。
- entity 類別以目標端 `_new` 的 eai:attributes 過濾欄位，被丟掉的欄位記錄在結果中。
- 目標端沒有的 app，其下物件略過並記錄（app 由人工安裝）。
- 工具不刪除任何目標端物件（KV Store 在 --overwrite 時清空 collection 資料除外）。
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .acl import apply_acl
from .catalog import KINDS, SPECIAL_STEPS, Kind
from .client import SplunkClient, SplunkError
from .config import Settings
from .handlers import auth, kvstore, lookups, users
from .overwrite import (
    backup_targets,
    enabled_input_names,
    leftover_resets,
    reset_defaults,
    same_name_elsewhere,
    stanza_key,
)
from .records import (
    entry_key,
    label,
    ns_owner,
    record_key,
    remap_missing_owner,
)
from .results import Results
from .store import read_json


def target_apps(dst: SplunkClient) -> set[str]:
    return {e["name"] for e in dst.list_entries(dst.svc("apps/local"))}


def target_users(dst: SplunkClient) -> set[str] | None:
    """目標端現有帳號；取不到時回傳 None（不改擁有者）。"""
    try:
        return {e["name"] for e in dst.list_entries(dst.svc("authentication/users"))}
    except SplunkError:
        return None


@dataclass(frozen=True)
class Schema:
    names: frozenset[str]
    patterns: tuple[re.Pattern, ...]

    def accepts(self, key: str) -> bool:
        return key in self.names or any(p.fullmatch(key) for p in self.patterns)


def schema_fields(dst: SplunkClient, kind: Kind, app: str = "search") -> Schema | None:
    """回傳目標端 `_new` 的欄位定義；conf 類別、全萬用字元或取不到時回傳 None（不過濾）。"""
    if kind.style == "conf":
        return None
    path = dst.svc(kind.endpoint, "_new") if kind.style == "global" else dst.ns(kind.endpoint, "nobody", app, "_new")
    try:
        entries = dst.list_entries(path)
    except SplunkError:
        return None
    if not entries:
        return None
    fields = entries[0].get("fields") or {}
    wildcard = [w for w in fields.get("wildcard") or [] if w]
    if any(w in {".*", "*"} for w in wildcard):
        return None
    patterns = []
    for w in wildcard:
        try:
            patterns.append(re.compile(w))
        except re.error:
            continue
    names = frozenset(fields.get("required") or []) | frozenset(fields.get("optional") or [])
    return Schema(names, tuple(patterns))


def filter_payload(content: dict, schema: Schema | None) -> tuple[dict, list[str]]:
    if schema is None:
        return dict(content), []
    keep, dropped = {}, []
    for k, v in content.items():
        if schema.accepts(k):
            keep[k] = v
        else:
            dropped.append(k)
    return keep, sorted(dropped)


def _collection_path(dst: SplunkClient, kind: Kind, rec: dict, name: str | None = None) -> str:
    if kind.style == "global":
        return dst.svc(kind.endpoint, name)
    return dst.ns(kind.endpoint, ns_owner(rec), rec["app"], name)


def import_kind(
    dst: SplunkClient,
    kind: Kind,
    records: list[dict],
    res: Results,
    *,
    apply: bool,
    overwrite: bool,
    apps: set[str],
    users_on_target: set[str] | None = None,
) -> None:
    if not records:
        return
    path = dst.svc(kind.endpoint) if kind.style == "global" else dst.ns(kind.endpoint)
    entries = dst.list_entries(path, kind.list_params)
    existing = {entry_key(e) if kind.style != "global" else ("", e["name"], ""): e for e in entries}
    defaults = reset_defaults(dst, kind, entries) if kind.style == "conf" and overwrite else None
    if kind.style == "conf" and overwrite and defaults is None and any(record_key(r) in existing for r in records):
        res.add(kind.name, "*", "defaults_unknown", "取不到新主機的 [default]，新主機多改的欄位可能沒有還原")
    migrated = {record_key(r) for r in records}
    enabled_inputs = enabled_input_names(entries) if kind.name == "inputs" else set()
    schema_cache: dict[str, Schema | None] = {}

    for rec in records:
        target = label(rec)
        if kind.acl and kind.style != "global":
            note = remap_missing_owner(rec, users_on_target)
            if note:
                res.add(kind.name, target, "owner_remapped", note)
                target = label(rec)
        if kind.style != "global" and rec["app"] not in apps:
            res.add(kind.name, target, "skipped_missing_app", f"目標端沒有 app `{rec['app']}`，請先安裝")
            continue
        if kind.style != "global":
            others = same_name_elsewhere(rec, entries, migrated)
            if others:
                res.add(kind.name, target, "same_name_elsewhere", "；".join(others))
        current = existing.get(record_key(rec))
        exists = current is not None
        if exists and not overwrite:
            res.add(kind.name, target, "skipped_exists")
            continue
        app = rec["app"] or "search"
        if app not in schema_cache:
            schema_cache[app] = schema_fields(dst, kind, app)
        payload, dropped = filter_payload(rec["content"], schema_cache[app])
        resets = leftover_resets(payload, current, defaults) if exists and kind.style == "conf" else {}
        payload.update(resets)
        detail = ""
        if stanza_key(rec["name"]) in enabled_inputs:
            payload["disabled"] = "0"
            detail = "新主機已啟用，維持啟用"
        if not apply:
            res.add(kind.name, target, "planned_update" if exists else "planned_create", detail, dropped, sorted(resets))
            continue
        try:
            if exists:
                dst.post(_collection_path(dst, kind, rec, rec["name"]), payload)
            else:
                dst.post(_collection_path(dst, kind, rec), {"name": rec["name"], **payload})
            if kind.acl and kind.style != "global":
                apply_acl(dst, kind.endpoint, rec)
            res.add(kind.name, target, "updated" if exists else "created", detail, dropped, sorted(resets))
        except SplunkError as e:
            res.add(kind.name, target, "error", str(e), dropped)


def import_all(
    dst: SplunkClient,
    run_dir: Path,
    settings: Settings,
    *,
    apply: bool,
    overwrite: bool,
    reset_passwords: bool,
    only: set[str] | None = None,
    log: Callable[[str], None] = print,
) -> Results:
    res = Results()
    conv = run_dir / "converted"
    if not conv.is_dir():
        raise FileNotFoundError(f"{conv} 不存在，請先執行 transform")
    apps = target_apps(dst)
    users_on_target = target_users(dst)
    skip = set(settings.skip_steps)
    if apply and overwrite:
        selected = {k.name for k in KINDS} | {"lookups"}
        backup = backup_targets(dst, run_dir, apps=apps, users_on_target=users_on_target,
                                selected=(selected & only if only else selected) - skip)
        if backup:
            log(f"  覆蓋前的新主機設定已備份：{backup}")

    steps: list[tuple[int, str, Callable[[], None]]] = []
    for kind in KINDS:
        def run(kind: Kind = kind) -> None:
            records = read_json(conv / f"{kind.name}.json", []) or []
            import_kind(dst, kind, records, res, apply=apply, overwrite=overwrite, apps=apps,
                        users_on_target=users_on_target)
        steps.append((kind.order, kind.name, run))

    steps += [
        (SPECIAL_STEPS["auth"], "auth",
         lambda: auth.import_(dst, run_dir, res, apply=apply, overwrite=overwrite)),
        (SPECIAL_STEPS["users"], "users",
         lambda: users.import_(dst, run_dir, res, apply=apply, overwrite=overwrite, reset_passwords=reset_passwords)),
        (SPECIAL_STEPS["kvstore_data"], "kvstore_data",
         lambda: kvstore.import_(dst, run_dir, res, apply=apply, overwrite=overwrite,
                                 batch_size=settings.kv_batch_size, target_apps=apps)),
        (SPECIAL_STEPS["lookups"], "lookups",
         lambda: lookups.import_(dst, run_dir, res, apply=apply, overwrite=overwrite,
                                 chunk_bytes=settings.lookup_chunk_bytes, target_apps=apps,
                                 users_on_target=users_on_target)),
    ]

    for _, name, fn in sorted(steps, key=lambda s: s[0]):
        if only and name not in only:
            continue
        if name in skip:
            res.add(name, "*", "skipped_by_setting", "SKIP_STEPS 設定不搬移，請人工處理")
            continue
        log(f"  {name} ...")
        try:
            fn()
        except SplunkError as e:
            res.add(name, "*", "error", str(e))
    return res
