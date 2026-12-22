"""從舊主機撈出「誰在送資料進來」的清單（唯讀搜尋）。

兩種來源：
1. forwarder（splunktcp）：_internal 的 metrics.log group=tcpin_connections → sources.csv
2. 網路 input（syslog 等 udp:/tcp: 來源）：以 tstats 依 source、host 統計 → syslog_sources.csv
   網路設備的 syslog 目的地通常直接設 IP，DNS 切換「不會」把它們轉到新主機。

接收端只看得到「誰送進來」，看不到送方的目的地設成 FQDN 還是 IP。所以用法是：
- 切換前：當作要通知 / 修改設定的清單。
- 切換後：再跑一次 `sources --hours 1`，仍然送到舊主機的，就是還要人工處理的對象。
"""

from __future__ import annotations

import csv
import ipaddress
from pathlib import Path

from .client import SplunkClient

FIELDS = ["sourceIp", "hostname", "fwdType", "version", "last_seen", "total_kb", "hostname_is_ip"]
SYSLOG_FIELDS = ["source", "host", "events", "last_seen", "host_is_ip"]


def build_spl(hours: int) -> str:
    return (
        f"search index=_internal source=*metrics.log* group=tcpin_connections earliest=-{int(hours)}h "
        "| stats latest(_time) as last_seen sum(kb) as total_kb latest(fwdType) as fwdType "
        "latest(version) as version by sourceIp hostname "
        '| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S") '
        "| sort - last_seen"
    )


def build_syslog_spl(hours: int) -> str:
    return (
        f'| tstats count as events latest(_time) as last_seen where index=* (source="udp:*" OR source="tcp:*") '
        f"earliest=-{int(hours)}h by source host "
        '| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S") '
        "| sort source - events"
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


def collect_syslog(src: SplunkClient, hours: int) -> list[dict]:
    rows = src.search_json(build_syslog_spl(hours))
    for r in rows:
        r["host_is_ip"] = "Y" if is_ip(str(r.get("host", ""))) else ""
    return rows


def _write(path: Path, rows: list[dict], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def write_csv(path: Path, rows: list[dict]) -> None:
    _write(path, rows, FIELDS)


def write_syslog_csv(path: Path, rows: list[dict]) -> None:
    _write(path, rows, SYSLOG_FIELDS)
