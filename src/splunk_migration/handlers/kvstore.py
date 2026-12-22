"""KV Store collection 資料。

collection 的定義由通用類別 kvstore_collections 處理（先匯入）；這裡只搬資料：
- 匯出：GET storage/collections/data/<c>，以 limit/skip 分頁。
- 匯入：預設以 batch_save upsert（保留 _key，不會重複）；
  --overwrite 時先清空目標 collection，再完整寫入，以來源為準。
"""

from __future__ import annotations

from pathlib import Path

from ..client import SplunkClient, SplunkError
from ..results import Results
from ..store import read_json, safe_filename, write_json

CONFIG = "storage/collections/config"
DATA = "storage/collections/data"
PAGE = 10000
DROP_FIELDS = {"_user"}


def fetch_all(client: SplunkClient, app: str, name: str, page: int = PAGE) -> list[dict]:
    docs: list[dict] = []
    skip = 0
    while True:
        batch = client.get_json(client.ns(DATA, "nobody", app, name), {"limit": page, "skip": skip})
        if not isinstance(batch, list):
            break
        docs.extend(batch)
        if len(batch) < page:
            break
        skip += page
    return docs


def export(src: SplunkClient, raw: Path) -> int:
    entries = [e for e in src.list_entries(src.ns(CONFIG)) if (e.get("acl") or {}).get("removable")]
    index = []
    for e in entries:
        app = (e.get("acl") or {}).get("app") or "search"
        item = {"app": app, "name": e["name"], "file": None, "count": 0, "error": None}
        try:
            docs = fetch_all(src, app, e["name"])
            rel = Path("kvstore") / safe_filename(app) / (safe_filename(e["name"]) + ".json")
            write_json(raw / rel, docs)
            item.update(file=rel.as_posix(), count=len(docs))
        except SplunkError as err:
            item["error"] = str(err)
        index.append(item)
    write_json(raw / "kvstore_data.json", index)
    return len(index)


def transform(raw: Path, conv: Path) -> dict:
    index = read_json(raw / "kvstore_data.json", []) or []
    write_json(conv / "kvstore_data.json", index)
    return {"total": len(index), "custom": len(index), "documents": sum(i["count"] for i in index)}


def clean(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k not in DROP_FIELDS}


def import_(dst: SplunkClient, run_dir: Path, res: Results, *, apply: bool, overwrite: bool,
            batch_size: int, target_apps: set[str]) -> None:
    index = read_json(run_dir / "converted" / "kvstore_data.json", []) or []
    for item in index:
        target = f"{item['app']}/{item['name']}"
        if item["error"]:
            res.add("kvstore_data", target, "error", f"匯出失敗：{item['error']}")
            continue
        if item["app"] not in target_apps:
            res.add("kvstore_data", target, "skipped_missing_app", f"目標端沒有 app `{item['app']}`")
            continue
        docs = [clean(d) for d in read_json(run_dir / "raw" / item["file"], []) or []]
        path = dst.ns(DATA, "nobody", item["app"], item["name"])
        try:
            if not apply:
                mode = "先清空再寫入" if overwrite else "upsert"
                res.add("kvstore_data", target, "planned_write", f"{len(docs)} 筆，{mode}")
                continue
            if overwrite:
                dst.delete(path)
            for i in range(0, len(docs), batch_size):
                dst.post_json(path + "/batch_save", docs[i : i + batch_size])
            res.add("kvstore_data", target, "written", f"{len(docs)} 筆" + ("（已先清空）" if overwrite else "（upsert）"))
        except SplunkError as e:
            res.add("kvstore_data", target, "error", str(e))


def count(client: SplunkClient, app: str, name: str) -> int:
    return len(fetch_all(client, app, name))
