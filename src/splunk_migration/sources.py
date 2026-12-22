"""從舊主機的 _internal 撈出 forwarder 連線來源清單（唯讀搜尋）。

注意：接收端只看得到「誰連進來」，看不到 forwarder 是用 FQDN 還是 IP 設定目的地。
所以這份清單有兩個用途：
1. 切換前：當作要通知、檢查的 forwarder 清單。
2. 切換（DNS 改指向新主機）之後：再跑一次 `sources --hours 1`，
   仍然連到舊主機的 forwarder，就是用 IP 直連或 DNS 快取未更新、需要人工處理的對象。
"""

from __future__ import annotations

import csv
import ipaddress
from pathlib import Path

from .client import SplunkClient

FIELDS = ["sourceIp", "hostname", "fwdType", "version", "last_seen", "total_kb", "hostname_is_ip"]


def build_spl(hours: int) -> str:
    return (
        f"search index=_internal source=*metrics.log* group=tcpin_connections earliest=-{int(hours)}h "
        "| stats latest(_time) as last_seen sum(kb) as total_kb latest(fwdType) as fwdType "
        "latest(version) as version by sourceIp hostname "
        '| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S") '
        "| sort - last_seen"
    )


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def collect(src: SplunkClient, hours: int) -> list[dict]:
    rows = src.search_json(build_spl(hours))
    for r in rows:
        r["hostname_is_ip"] = "Y" if is_ip(str(r.get("hostname", ""))) else ""
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
