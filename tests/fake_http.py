"""測試用的假 transport，提供測試需要的 respx 介面子集合。

    router.get(url).respond(json=...)
    router.post(url__regex=r"...").respond(text=...)
    router.route(host="src.example").mock(side_effect=handler)
    route.side_effect = [response(...), ...]
    route.called / route.call_count / route.calls.last.request
    router.calls  # 所有請求

沒有任何 route 符合時拋出 AssertionError，避免測試意外打到真實網路。
"""

from __future__ import annotations

import json as _json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from splunk_migration.transport import Request, Response


def response(status: int = 200, *, json: Any = None, text: str | None = None, content: bytes | None = None) -> Response:
    if json is not None:
        return Response(status, {"Content-Type": "application/json"}, _json.dumps(json).encode("utf-8"))
    if text is not None:
        return Response(status, {"Content-Type": "text/plain"}, text.encode("utf-8"))
    return Response(status, {}, content or b"")


@dataclass
class Call:
    request: Request
    response: Response


class CallList(list):
    @property
    def last(self) -> Call:
        return self[-1]


class Route:
    def __init__(self, method: str | None, url: str | None, url_regex: str | None, host: str | None):
        self.method = method
        self.url = url
        self.url_regex = re.compile(url_regex) if url_regex else None
        self.host = host
        self.calls: CallList = CallList()
        self._response: Response = response(200)
        self.side_effect: Callable[[Request], Response] | list[Response] | None = None
        self._iter: Iterator[Response] | None = None

    # ---- 設定 ----------------------------------------------------------
    def respond(self, status: int = 200, **kwargs: Any) -> Route:
        self._response = response(status, **kwargs)
        return self

    def mock(self, side_effect: Callable[[Request], Response] | list[Response]) -> Route:
        self.side_effect = side_effect
        return self

    # ---- 查詢 ----------------------------------------------------------
    @property
    def called(self) -> bool:
        return bool(self.calls)

    @property
    def call_count(self) -> int:
        return len(self.calls)

    # ---- 內部 ----------------------------------------------------------
    def matches(self, request: Request) -> bool:
        if self.method and request.method != self.method:
            return False
        if self.host and request.url.host != self.host:
            return False
        target = request.url.without_query
        if self.url is not None and self.url != target and unquote(self.url) != unquote(target):
            return False
        return not (self.url_regex and not self.url_regex.search(target))

    def handle(self, request: Request) -> Response:
        if callable(self.side_effect):
            resp = self.side_effect(request)
        elif isinstance(self.side_effect, list):
            if self._iter is None:
                self._iter = iter(self.side_effect)
            resp = next(self._iter)
        else:
            resp = self._response
        self.calls.append(Call(request, resp))
        return resp


class FakeRouter:
    def __init__(self) -> None:
        self.routes: list[Route] = []
        self.calls: CallList = CallList()

    def _add(self, method: str | None, url: str | None = None, *, url__regex: str | None = None,
             host: str | None = None) -> Route:
        route = Route(method, url, url__regex, host)
        self.routes.append(route)
        return route

    def get(self, url: str | None = None, **kw: Any) -> Route:
        return self._add("GET", url, **kw)

    def post(self, url: str | None = None, **kw: Any) -> Route:
        return self._add("POST", url, **kw)

    def delete(self, url: str | None = None, **kw: Any) -> Route:
        return self._add("DELETE", url, **kw)

    def route(self, **kw: Any) -> Route:
        return self._add(None, None, **kw)

    # Transport 介面
    def send(self, request: Request) -> Response:
        for route in self.routes:
            if route.matches(request):
                resp = route.handle(request)
                self.calls.append(Call(request, resp))
                return resp
        raise AssertionError(f"沒有 mock 的請求：{request.method} {request.url}")
