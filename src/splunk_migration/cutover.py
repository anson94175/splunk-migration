"""切換日：啟用新主機上匯入時被停用的 saved searches 與 inputs；--rollback 時反向停用。

- 只啟用「來源端原本就是啟用」的物件。
- monitor / script input 只啟用 cutover-confirm.txt 中已勾選（去掉 #）的項目。
- 每次執行都寫一份 exports/<run>/cutover-<ts>-enable.json（或 -rollback.json）紀錄，rollback 依照最新一份紀錄反向操作。
- 新主機上原本就啟用的 input 不列入紀錄，rollback 不會停掉它。
- 完全不連舊主機。
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .client import SplunkClient, SplunkError
from .overwrite import is_enabled
from .records import entry_key, label, ns_owner, record_key
from .store import read_json, timestamp, write_json
from .transform import input_type

INPUT_ENDPOINTS = {
    "monitor": "data/inputs/monitor",
    "batch": "data/inputs/monitor",
    "script": "data/inputs/script",
    "tcp": "data/inputs/tcp/raw",
    "splunktcp": "data/inputs/tcp/cooked",
    "splunktcp-ssl": "data/inputs/tcp/ssl",
    "udp": "data/inputs/udp",
    "http": "data/inputs/http",
}


def toggle_path(dst: SplunkClient, rec: dict, action: str) -> str | None:
    """回傳 enable / disable 的 REST 路徑；無法對應時回傳 None。"""
    owner, app, name = ns_owner(rec), rec["app"], rec["name"]
    if rec["kind"] == "savedsearches":
        return dst.ns("saved/searches", owner, app, name) + f"/{action}"
    if rec["kind"] == "inputs":
        itype = input_type(name)
        endpoint = INPUT_ENDPOINTS.get(itype)
        if not endpoint:
            return None
        if "://" in name:
            target = name.split("://", 1)[1]
            if itype in {"splunktcp", "splunktcp-ssl", "tcp", "udp"}:
                target = target.lstrip(":")
        elif itype == "http":
            target = "http"  # 全域 HEC 開關 [http]
        else:
            return None
        return dst.ns(endpoint, "nobody", app, target) + f"/{action}"
    return None


def read_confirmed(run_dir: Path) -> set[tuple[str, str]]:
    path = run_dir / "cutover-confirm.txt"
    if not path.is_file():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t", 1)
        if len(parts) == 2:
            out.add((parts[0].strip(), parts[1].strip()))
    return out


def candidates(run_dir: Path) -> tuple[list[dict], list[str]]:
    conv = run_dir / "converted"
    confirmed = read_confirmed(run_dir)
    picked: list[dict] = []
    notes: list[str] = []
    for kind in ("savedsearches", "inputs"):
        for rec in read_json(conv / f"{kind}.json", []) or []:
            if rec["orig_disabled"]:
                continue
            needs_confirm = kind == "inputs" and input_type(rec["name"]) in {"monitor", "batch", "script"}
            if needs_confirm and (rec["app"], rec["name"]) not in confirmed:
                notes.append(f"未勾選，不啟用：{label(rec)}")
                continue
            picked.append(rec)
    return picked, notes


def latest_log(run_dir: Path) -> Path | None:
    # cutover-<ts>-enable.json / cutover-<ts>-rollback.json：同一秒內 enable 排在 rollback 之前
    logs = sorted(run_dir.glob("cutover-*-enable.json")) + sorted(run_dir.glob("cutover-*-rollback.json"))
    logs.sort(key=lambda p: p.name)
    return logs[-1] if logs else None


def _already_enabled_inputs(dst: SplunkClient, picked: list[dict]) -> set[tuple[str, str, str]]:
    if not any(r["kind"] == "inputs" for r in picked):
        return set()
    return {entry_key(e) for e in dst.list_entries(dst.ns("configs/conf-inputs")) if is_enabled(e)}


def _enabled_by_last_cutover(run_dir: Path) -> set[str]:
    """上一次 cutover（尚未 rollback）啟用的路徑；重跑時要留在紀錄裡，rollback 才能完整還原。"""
    record = latest_log(run_dir)
    data = read_json(record) if record else {}
    return {i["path"] for i in data["enabled"]} if data.get("mode") == "cutover" else set()


def cutover(dst: SplunkClient, run_dir: Path, *, apply: bool, log: Callable[[str], None] = print) -> dict:
    picked, notes = candidates(run_dir)
    done, errors, manual = [], [], []
    active = _already_enabled_inputs(dst, picked)
    ours = _enabled_by_last_cutover(run_dir)
    for rec in picked:
        path = toggle_path(dst, rec, "enable")
        if path is None:
            manual.append(label(rec))
            continue
        if rec["kind"] == "inputs" and record_key(rec) in active and path not in ours:
            notes.append(f"新主機原本就已啟用，不變更：{label(rec)}")
            continue
        if not apply:
            done.append({"kind": rec["kind"], "target": label(rec), "path": path, "planned": True})
            continue
        try:
            dst.post(path)
            done.append({"kind": rec["kind"], "target": label(rec), "path": path})
        except SplunkError as e:
            errors.append({"target": label(rec), "error": str(e)})
    result = {"mode": "cutover", "applied": apply, "enabled": done, "errors": errors,
              "manual": manual, "notes": notes}
    if apply:
        out = run_dir / f"cutover-{timestamp()}-enable.json"
        write_json(out, result)
        log(f"紀錄已寫入 {out}")
    return result


def rollback(dst: SplunkClient, run_dir: Path, *, apply: bool, log: Callable[[str], None] = print) -> dict:
    record = latest_log(run_dir)
    if record is None:
        raise FileNotFoundError("找不到 cutover 紀錄（cutover-*.json），無法 rollback")
    data = read_json(record)
    if data.get("mode") != "cutover":
        raise RuntimeError(f"最新紀錄 {record.name} 不是 cutover 紀錄（可能已經 rollback 過）")
    done, errors = [], []
    for item in data["enabled"]:
        path = item["path"].rsplit("/", 1)[0] + "/disable"
        if not apply:
            done.append({**item, "path": path, "planned": True})
            continue
        try:
            dst.post(path)
            done.append({**item, "path": path})
        except SplunkError as e:
            errors.append({"target": item["target"], "error": str(e)})
    result = {"mode": "rollback", "applied": apply, "of": record.name, "disabled": done, "errors": errors}
    if apply:
        out = run_dir / f"cutover-{timestamp()}-rollback.json"
        write_json(out, result)
        log(f"紀錄已寫入 {out}")
    return result
