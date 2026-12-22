"""exports/<timestamp>/ 目錄結構與檔案讀寫。

exports/<ts>/
  raw/          export 的原始資料（來源端 REST 回應）
  converted/    transform 後的紀錄
  report.md     transform 報告（UTF-8 with BOM）
  ...
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def new_run_dir(exports_dir: Path) -> Path:
    run = exports_dir / timestamp()
    (run / "raw").mkdir(parents=True, exist_ok=False)
    return run


def latest_run_dir(exports_dir: Path) -> Path:
    runs = sorted(p for p in exports_dir.glob("*") if p.is_dir() and (p / "raw").is_dir())
    if not runs:
        raise FileNotFoundError(f"{exports_dir} 底下沒有任何 export 結果，請先執行 export")
    return runs[-1]


def resolve_run(exports_dir: Path, run: str | None) -> Path:
    if not run:
        return latest_run_dir(exports_dir)
    p = Path(run)
    if not p.is_dir():
        p = exports_dir / run
    if not p.is_dir():
        raise FileNotFoundError(f"找不到 run 目錄：{run}")
    return p


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def read_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    # utf-8-sig：接受帶 BOM 的檔案（例如以 Windows 記事本 / PowerShell 5.1 編輯過）
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_text_bom(path: Path, text: str) -> None:
    """給人看的報告用 UTF-8 with BOM，避免 Windows 記事本 / Excel 開啟亂碼。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8-sig", newline="\r\n")


def safe_filename(name: str) -> str:
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name)
