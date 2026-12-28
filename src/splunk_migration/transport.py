"""只用 Python 標準函式庫的 HTTP 層（工作機不需要安裝任何第三方套件）。

- UrllibTransport 預設不走 proxy（ProxyHandler({})），也不讀 HTTP(S)_PROXY 環境變數；
  只有明確傳入 proxy（Mattermost 查詢用）時才經過 proxy，Splunk 連線一律不傳。
- TLS：verify=False → 不驗證（只允許舊主機）；verify=<路徑> → 以該 CA bundle 驗證；
  verify=True → 系統預設（Windows 上為 Windows 憑證存放區）。
- 4xx / 5xx 不拋例外，轉成 Response 交給上層判斷。
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import unquote, urlsplit


class URL:
    def __init__(self, url: str):
        self._url = url
        self._parts = urlsplit(url)

    def __str__(self) -> str:
        return self._url

    def __repr__(self) -> str:
        return f"URL({self._url!r})"

    @property
    def host(self) -> str:
        return self._parts.hostname or ""

    @property
    def path(self) -> str:
        """解碼後的路徑。"""
        return unquote(self._parts.path)

    @property
    def raw_path(self) -> bytes:
        """未解碼的路徑（含查詢字串），即實際送出的內容。"""
        raw = self._parts.path + (f"?{self._parts.query}" if self._parts.query else "")
        return raw.encode("ascii")

    @property
    def without_query(self) -> str:
        p = self._parts
        return f"{p.scheme}://{p.netloc}{p.path}"


@dataclass
class Request:
    method: str
    url: URL
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""


@dataclass
class Response:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8-sig"))


class Transport(Protocol):
    def send(self, request: Request) -> Response: ...


def make_ssl_context(verify: bool | str, check_hostname: bool = True) -> ssl.SSLContext:
    """verify=False：不驗證。其餘情況一律驗證憑證鏈；check_hostname=False 時只略過名稱比對。"""
    if verify is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ctx = ssl.create_default_context(cafile=verify) if isinstance(verify, str) else ssl.create_default_context()
    ctx.check_hostname = check_hostname  # verify_mode 維持 CERT_REQUIRED
    return ctx


class UrllibTransport:
    def __init__(self, verify: bool | str = True, timeout: float = 300.0, check_hostname: bool = True,
                 proxy: str | None = None):
        self.timeout = timeout
        self.ssl_context = make_ssl_context(verify, check_hostname)
        self.proxies = {"http": proxy, "https": proxy} if proxy else {}
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(self.proxies),
            urllib.request.HTTPSHandler(context=self.ssl_context),
        )

    def send(self, request: Request) -> Response:
        req = urllib.request.Request(
            str(request.url),
            data=request.content if request.content or request.method in {"POST", "PUT"} else None,
            headers=request.headers,
            method=request.method,
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return Response(resp.status, dict(resp.headers.items()), resp.read())
        except urllib.error.HTTPError as e:
            body = e.read() if e.fp is not None else b""
            return Response(e.code, dict(e.headers.items()) if e.headers else {}, body)
