"""Splunk REST API 用戶端。

- 只用標準函式庫（見 transport.py）；連 Splunk 一律不走任何 proxy，也不讀 HTTP(S)_PROXY。
- read_only=True（舊主機）時，只允許 GET，以及登入、搜尋 export 這兩種 POST；
  其他任何寫入一律拋出 ReadOnlyViolation，從程式層面保證不改舊主機的設定。
- 搜尋端點依版本自動選擇：9.x 以前用 v1（8.0.2 沒有 v2），之後用 v2（10.x 預設停用 v1）。
"""

from __future__ import annotations

import json
from typing import Any, Self
from urllib.parse import quote, urlencode

from .transport import URL, Request, Response, Transport, UrllibTransport


class SplunkError(RuntimeError):
    def __init__(self, status: int, message: str, path: str):
        super().__init__(f"HTTP {status} {path}: {message}")
        self.status = status
        self.message = message
        self.path = path


class ReadOnlyViolation(RuntimeError):
    pass


def q(value: str) -> str:
    return quote(value, safe="")


def to_form_value(value: Any) -> Any:
    """REST 表單值：布林轉 1/0、None 轉空字串、list 保留（urlencode(doseq=True) 會展開成重複欄位）。"""
    if isinstance(value, bool):
        return "1" if value else "0"
    if value is None:
        return ""
    if isinstance(value, list):
        return [to_form_value(v) for v in value]
    if isinstance(value, (dict,)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


class SplunkClient:
    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        *,
        verify: bool | str = True,
        read_only: bool = False,
        timeout: float = 300.0,
        transport: Transport | None = None,
        label: str = "splunk",
        check_hostname: bool = True,
    ):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self._password = password
        self.read_only = read_only
        self.label = label
        self.version: str | None = None
        self.server_name: str | None = None
        self.headers: dict[str, str] = {"User-Agent": "splunk-migration"}
        self._transport: Transport = transport or UrllibTransport(verify, timeout, check_hostname)

    # ---- 生命週期 -------------------------------------------------------
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        """urllib 每次請求各自連線，沒有需要釋放的資源；保留介面相容。"""
        self.headers.pop("Authorization", None)

    def login(self) -> None:
        r = self._request(
            "POST",
            "/services/auth/login",
            data={"username": self.username, "password": self._password, "output_mode": "json"},
        )
        key = r.json()["sessionKey"]
        self.headers["Authorization"] = f"Splunk {key}"
        info = self.get_json("/services/server/info")["entry"][0]["content"]
        self.version = str(info.get("version", ""))
        self.server_name = info.get("serverName")

    @property
    def major(self) -> int:
        try:
            return int((self.version or "0").split(".")[0])
        except ValueError:
            return 0

    # ---- 路徑 -----------------------------------------------------------
    @staticmethod
    def ns(endpoint: str, owner: str = "-", app: str = "-", name: str | None = None) -> str:
        path = f"/servicesNS/{q(owner)}/{q(app)}/{endpoint}"
        return f"{path}/{q(name)}" if name is not None else path

    @staticmethod
    def svc(endpoint: str, name: str | None = None) -> str:
        path = f"/services/{endpoint}"
        return f"{path}/{q(name)}" if name is not None else path

    def search_path(self, owner: str = "nobody", app: str = "search") -> str:
        endpoint = "search/v2/jobs/export" if self.major >= 9 else "search/jobs/export"
        return self.ns(endpoint, owner, app)

    # ---- 底層請求 -------------------------------------------------------
    def _allowed_when_read_only(self, method: str, path: str) -> bool:
        if method == "GET":
            return True
        return method == "POST" and (
            path == "/services/auth/login"
            or path.endswith(("/search/jobs/export", "/search/v2/jobs/export"))
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        if self.read_only and not self._allowed_when_read_only(method, path):
            raise ReadOnlyViolation(f"{self.label} 為唯讀，拒絕 {method} {path}")
        url = self.base_url + path
        if params:
            url += "?" + urlencode(params, doseq=True)
        hdrs = {**self.headers, **(headers or {})}
        body = content or b""
        if data is not None:
            body = urlencode(data, doseq=True).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        r = self._transport.send(Request(method, URL(url), hdrs, body))
        if r.status_code >= 400:
            raise SplunkError(r.status_code, _error_message(r), path)
        return r

    # ---- 便利方法 -------------------------------------------------------
    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        r = self._request("GET", path, params={"output_mode": "json", **(params or {})})
        return r.json()

    def list_entries(self, path: str, params: dict[str, Any] | None = None) -> list[dict]:
        """count=0 取回全部項目。"""
        body = self.get_json(path, {"count": 0, **(params or {})})
        return body.get("entry", []) if isinstance(body, dict) else []

    def exists(self, path: str) -> bool:
        try:
            self.get_json(path)
            return True
        except SplunkError as e:
            if e.status == 404:
                return False
            raise

    def post(self, path: str, data: dict[str, Any] | None = None) -> Any:
        form = {k: to_form_value(v) for k, v in (data or {}).items()}
        form["output_mode"] = "json"
        r = self._request("POST", path, data=form)
        return _json_or_none(r)

    def post_json(self, path: str, body: Any) -> Any:
        r = self._request(
            "POST",
            path,
            content=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        return _json_or_none(r)

    def delete(self, path: str) -> None:
        self._request("DELETE", path, params={"output_mode": "json"})

    # ---- 搜尋 -----------------------------------------------------------
    def search_csv(self, spl: str, owner: str = "nobody", app: str = "search") -> str:
        r = self._request(
            "POST",
            self.search_path(owner, app),
            data={"search": spl, "output_mode": "csv"},
        )
        return r.content.decode("utf-8-sig")

    def search_json(self, spl: str, owner: str = "nobody", app: str = "search") -> list[dict]:
        r = self._request(
            "POST",
            self.search_path(owner, app),
            data={"search": spl, "output_mode": "json"},
        )
        results: list[dict] = []
        for line in r.text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("preview"):
                continue
            if "result" in obj:
                results.append(obj["result"])
            for msg in obj.get("messages", []) or []:
                if str(msg.get("type", "")).upper() in {"ERROR", "FATAL"}:
                    raise SplunkError(400, msg.get("text", "search error"), "search")
        return results


def _json_or_none(r: Response) -> Any:
    if not r.content:
        return None
    try:
        return r.json()
    except ValueError:
        return None


def _error_message(r: Response) -> str:
    try:
        body = r.json()
        msgs = body.get("messages") if isinstance(body, dict) else None
        if msgs:
            return "; ".join(str(m.get("text", "")) for m in msgs)
    except ValueError:
        pass
    return r.text[:500]
