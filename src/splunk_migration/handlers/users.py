"""使用者帳號。

- 密碼雜湊無法用 API 搬：新帳號產生隨機暫時密碼，並設 force_change_pass=1。
- 已存在的帳號：預設略過；--overwrite 時只更新 roles / email / realname / defaultApp / tz，
  加 --reset-passwords 才會重設密碼。
- LDAP / SAML 帳號（type 不是 Splunk）不建立本機帳號。
- 目標端的 admin（執行搬移用的帳號）一律不動。
"""

from __future__ import annotations

import csv
import secrets
import string
from pathlib import Path

from ..client import SplunkClient, SplunkError
from ..results import Results
from ..store import read_json, write_json

ENDPOINT = "authentication/users"
ATTRS = ["roles", "email", "realname", "defaultApp", "tz"]
PROTECTED = {"admin", "splunk-system-user"}


def export(src: SplunkClient, raw: Path) -> int:
    entries = src.list_entries(src.svc(ENDPOINT))
    write_json(raw / "users.json", entries)
    return len(entries)


def transform(raw: Path, conv: Path) -> dict:
    entries = read_json(raw / "users.json", []) or []
    records, external = [], []
    for e in entries:
        c = e.get("content") or {}
        utype = str(c.get("type", "Splunk"))
        rec = {"name": e["name"], "type": utype, "content": {k: c[k] for k in ATTRS if k in c}}
        if utype != "Splunk":
            external.append(rec)
            continue
        if e["name"] in PROTECTED:
            continue
        records.append(rec)
    write_json(conv / "users.json", records)
    write_json(conv / "users_external.json", external)
    return {"total": len(entries), "custom": len(records), "external": len(external)}


def temp_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(length))
    # 確保符合常見密碼複雜度規則
    return core + secrets.choice(string.ascii_uppercase) + secrets.choice(string.ascii_lowercase) + secrets.choice(string.digits) + "!"


def import_(
    dst: SplunkClient,
    run_dir: Path,
    res: Results,
    *,
    apply: bool,
    overwrite: bool,
    reset_passwords: bool,
) -> None:
    records = read_json(run_dir / "converted" / "users.json", []) or []
    existing = {e["name"] for e in dst.list_entries(dst.svc(ENDPOINT))}
    issued: list[tuple[str, str]] = []

    for rec in records:
        name = rec["name"]
        attrs = {k: v for k, v in rec["content"].items() if v not in (None, "", [])}
        try:
            if name in existing:
                if not overwrite:
                    res.add("users", name, "skipped_exists")
                    continue
                data = dict(attrs)
                if reset_passwords:
                    pw = temp_password()
                    data.update(password=pw, force_change_pass="1")
                if apply:
                    dst.post(dst.svc(ENDPOINT, name), data)
                    if reset_passwords:
                        issued.append((name, data["password"]))
                res.add("users", name, "updated" if apply else "planned_update",
                        "含重設密碼" if reset_passwords else "不重設密碼")
            else:
                if apply:
                    pw = temp_password()
                    dst.post(dst.svc(ENDPOINT), {"name": name, "password": pw, "force_change_pass": "1", **attrs})
                    issued.append((name, pw))
                res.add("users", name, "created" if apply else "planned_create")
        except SplunkError as e:
            res.add("users", name, "error", str(e))

    for rec in read_json(run_dir / "converted" / "users_external.json", []) or []:
        res.add("users", rec["name"], "skipped_external", f"{rec['type']} 帳號，登入時由外部驗證自動建立")

    if issued:
        write_passwords(run_dir, issued)


def write_passwords(run_dir: Path, issued: list[tuple[str, str]]) -> Path:
    path = run_dir / "users-temp-passwords.csv"
    new = not path.exists()
    with path.open("a", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["username", "temp_password"])
        w.writerows(issued)
    return path
