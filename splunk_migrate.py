"""免安裝啟動檔：只需要 Python 3.11 以上，不需要 uv、虛擬環境或任何第三方套件。

用法（在專案根目錄）：
    python splunk_migrate.py check
    python splunk_migrate.py export
"""

import sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036 - 給用舊版 Python 執行的人看清楚的錯誤
    sys.exit(f"需要 Python 3.11 以上，目前是 {sys.version.split()[0]}")

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from splunk_migration.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
