"""Lookup CSV 檔案內容。

- 匯出：在來源端以 `| inputlookup` 搜尋（唯讀）取得 CSV。
- 匯入：比對目標端內容的雜湊值，相同就略過；不同（或不存在）時整份取代：
  依位元組上限切塊，第一塊 outputlookup append=false，其餘 append=true。
  寫入用 `| makeresults format=csv data="..."`（9.x 以後才有，只在目標端 10.x 使用）。
"""

from __future__ import annotations

import csv
import hashlib
import io
from pathlib import Path

from ..catalog import BUILTIN_LOOKUP_FILES, RUNTIME_LOOKUP_APPS
from ..client import SplunkClient, SplunkError
from ..records import make_record, ns_owner, remap_missing_owner
from ..results import Results
from ..store import read_json, safe_filename, write_json
from ..transform import resolve_owner

ENDPOINT = "data/lookup-table-files"
UNSUPPORTED_EXT = (".gz", ".kmz", ".kml")


def _spl_quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def export(src: SplunkClient, raw: Path) -> int:
    entries = [
        e for e in src.list_entries(src.ns(ENDPOINT))
        if (e.get("acl") or {}).get("removable") and e["name"] not in BUILTIN_LOOKUP_FILES
    ]
    index = []
    for e in entries:
        rec = make_record("lookups", e)
        item = {"entry": e, "file": None, "error": None}
        if rec["name"].lower().endswith(UNSUPPORTED_EXT):
            item["error"] = "壓縮 / 地理 lookup 無法透過搜尋搬移，請人工複製"
        else:
            try:
                text = src.search_csv(f"| inputlookup {_spl_quote(rec['name'])}", ns_owner(rec), rec["app"])
                rel = Path("lookups") / safe_filename(rec["app"]) / safe_filename(rec["owner"]) / safe_filename(rec["name"])
                (raw / rel).parent.mkdir(parents=True, exist_ok=True)
                (raw / rel).write_text(text, encoding="utf-8", newline="")
                item["file"] = rel.as_posix()
            except SplunkError as err:
                item["error"] = str(err)
        index.append(item)
    write_json(raw / "lookups.json", index)
    return len(index)


def transform(raw: Path, conv: Path, known_users: set[str]) -> dict:
    out = []
    items = read_json(raw / "lookups.json", []) or []
    for item in items:
        rec = make_record("lookups", item["entry"])
        if rec["app"] in RUNTIME_LOOKUP_APPS:
            continue
        rec["content"] = {}
        rec["file"] = item["file"]
        if item["error"]:
            rec["manual"].append(item["error"])
        resolve_owner(rec, known_users)
        out.append(rec)
    write_json(conv / "lookups.json", out)
    return {"total": len(items), "custom": len(out), "skipped_builtin": len(items) - len(out)}


def normalize(text: str) -> str:
    rows = list(csv.reader(io.StringIO(text)))
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(r for r in rows if r)
    return buf.getvalue()


def digest(text: str) -> str:
    return hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()


def chunks(text: str, max_bytes: int) -> list[str]:
    """切成多塊 CSV，每塊都帶表頭。"""
    rows = [r for r in csv.reader(io.StringIO(text)) if r]
    if not rows:
        return []
    header, body = rows[0], rows[1:]

    def render(rs: list[list[str]]) -> str:
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(header)
        w.writerows(rs)
        return buf.getvalue().rstrip("\n")

    out: list[str] = []
    cur: list[list[str]] = []
    size = len(render([]).encode("utf-8"))
    for r in body:
        line = render([r]).split("\n", 1)[1]
        n = len(line.encode("utf-8")) + 1
        if cur and size + n > max_bytes:
            out.append(render(cur))
            cur, size = [], len(render([]).encode("utf-8"))
        cur.append(r)
        size += n
    if cur:
        out.append(render(cur))
    return out


def build_spl(chunk: str, filename: str, append: bool) -> str:
    return (
        f"| makeresults format=csv data={_spl_quote(chunk)} "
        f"| outputlookup append={'true' if append else 'false'} {_spl_quote(filename)}"
    )


def current_contents(dst: SplunkClient, run_dir: Path, target_apps: set[str],
                     users_on_target: set[str] | None) -> list[dict]:
    """新主機上即將被取代（已存在且內容不同）的 lookup 原內容，供覆蓋前備份。"""
    existing = {((e.get("acl") or {}).get("app"), e["name"]): e for e in dst.list_entries(dst.ns(ENDPOINT))}
    out = []
    for rec in read_json(run_dir / "converted" / "lookups.json", []) or []:
        entry = existing.get((rec["app"], rec["name"]))
        if rec["manual"] or rec["app"] not in target_apps or entry is None:
            continue
        remap_missing_owner(rec, users_on_target)
        current = dst.search_csv(f"| inputlookup {_spl_quote(rec['name'])}", ns_owner(rec), rec["app"])
        if digest(current) != digest((run_dir / "raw" / rec["file"]).read_text(encoding="utf-8")):
            out.append({**entry, "csv": current})
    return out


def import_(dst: SplunkClient, run_dir: Path, res: Results, *, apply: bool, overwrite: bool,
            chunk_bytes: int, target_apps: set[str],
            users_on_target: set[str] | None = None) -> None:
    from ..acl import apply_acl

    records = read_json(run_dir / "converted" / "lookups.json", []) or []
    existing = {(( e.get("acl") or {}).get("app"), e["name"]) for e in dst.list_entries(dst.ns(ENDPOINT))}
    for rec in records:
        target = f"{rec['app']}/{rec['name']}"
        if rec["manual"]:
            res.add("lookups", target, "manual", "; ".join(rec["manual"]))
            continue
        if rec["app"] not in target_apps:
            res.add("lookups", target, "skipped_missing_app", f"目標端沒有 app `{rec['app']}`")
            continue
        note = remap_missing_owner(rec, users_on_target)
        if note:
            res.add("lookups", target, "owner_remapped", note)
        text = (run_dir / "raw" / rec["file"]).read_text(encoding="utf-8")
        owner = ns_owner(rec)
        exists = (rec["app"], rec["name"]) in existing
        try:
            if exists:
                current = dst.search_csv(f"| inputlookup {_spl_quote(rec['name'])}", owner, rec["app"])
                if digest(current) == digest(text):
                    res.add("lookups", target, "unchanged")
                    continue
                if not overwrite:
                    res.add("lookups", target, "skipped_exists", "內容不同，需加 --overwrite 才會整份取代")
                    continue
            parts = chunks(text, chunk_bytes)
            if not parts:
                res.add("lookups", target, "manual", "空的 lookup（只有表頭或沒有內容），請人工建立")
                continue
            if apply:
                for i, part in enumerate(parts):
                    dst.search_json(build_spl(part, rec["name"], append=i > 0), owner, rec["app"])
                apply_acl(dst, ENDPOINT, rec)
            action = ("updated" if exists else "created") if apply else ("planned_update" if exists else "planned_create")
            res.add("lookups", target, action, f"{len(parts)} 批")
        except SplunkError as e:
            res.add("lookups", target, "error", str(e))
