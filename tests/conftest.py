from __future__ import annotations

import pytest
import respx

from splunk_migration.client import SplunkClient

SRC = "https://src.example:8089"
DST = "https://dst.example:8089"


def entry(name, content=None, *, app="search", owner="nobody", sharing="app", removable=True, perms=None):
    return {
        "name": name,
        "content": content or {},
        "acl": {"app": app, "owner": owner, "sharing": sharing, "removable": removable,
                "perms": perms if perms is not None else {"read": ["*"], "write": ["admin"]}},
    }


def feed(entries):
    return {"entry": entries}


def mock_login(router, base, version):
    router.post(f"{base}/services/auth/login").respond(json={"sessionKey": "sess"})
    router.get(f"{base}/services/server/info").respond(
        json={"entry": [{"content": {"version": version, "serverName": base.split("//")[1].split(":")[0]}}]}
    )


@pytest.fixture
def router():
    with respx.mock(assert_all_called=False) as r:
        yield r


@pytest.fixture
def src(router):
    mock_login(router, SRC, "8.0.2")
    c = SplunkClient(SRC, "admin", "x", read_only=True, label="src")
    c.login()
    yield c
    c.close()


@pytest.fixture
def dst(router):
    mock_login(router, DST, "10.6.2.5")
    c = SplunkClient(DST, "admin", "x", label="dst")
    c.login()
    yield c
    c.close()


def writes(router, base):
    """目標端登入以外的寫入請求。"""
    return [
        call.request for call in router.calls
        if str(call.request.url).startswith(base)
        and call.request.method != "GET"
        and not call.request.url.path.endswith("/auth/login")
    ]
