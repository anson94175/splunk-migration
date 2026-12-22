"""從 .env / 環境變數讀取設定。密碼只存在記憶體，不寫入任何輸出檔。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Endpoint:
    url: str
    username: str
    password: str
    verify: bool | str  # True / False / CA bundle 路徑


@dataclass(frozen=True)
class Settings:
    src: Endpoint
    dst: Endpoint
    expected_src_version: str
    expected_dst_version: str
    lookup_chunk_bytes: int
    kv_batch_size: int
    exports_dir: Path


def _truthy(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"缺少必要設定 {name}，請檢查 .env")
    return value


def _verify(prefix: str, allow_insecure: bool) -> bool | str:
    ca = os.environ.get(f"{prefix}_CA_BUNDLE", "").strip()
    if ca:
        if not Path(ca).is_file():
            raise ConfigError(f"{prefix}_CA_BUNDLE 指定的檔案不存在：{ca}")
        return ca
    verify = _truthy(os.environ.get(f"{prefix}_VERIFY_TLS"), True)
    if not verify and not allow_insecure:
        raise ConfigError(f"{prefix}_VERIFY_TLS=false 不被允許：新主機一定要驗證 TLS，請改設 {prefix}_CA_BUNDLE")
    return verify


def load_settings(env_file: str | os.PathLike | None = ".env") -> Settings:
    if env_file and Path(env_file).is_file():
        load_dotenv(env_file, override=False)
    src = Endpoint(
        url=_required("SRC_URL"),
        username=_required("SRC_USERNAME"),
        password=_required("SRC_PASSWORD"),
        verify=_verify("SRC", allow_insecure=True),
    )
    dst = Endpoint(
        url=_required("DST_URL"),
        username=_required("DST_USERNAME"),
        password=_required("DST_PASSWORD"),
        verify=_verify("DST", allow_insecure=False),
    )
    return Settings(
        src=src,
        dst=dst,
        expected_src_version=os.environ.get("EXPECTED_SRC_VERSION", "8.0.2"),
        expected_dst_version=os.environ.get("EXPECTED_DST_VERSION", "10.6.2.5"),
        lookup_chunk_bytes=int(os.environ.get("LOOKUP_CHUNK_BYTES", "100000")),
        kv_batch_size=int(os.environ.get("KV_BATCH_SIZE", "500")),
        exports_dir=Path(os.environ.get("EXPORTS_DIR", "exports")),
    )


def ldap_bind_password(strategy: str) -> str | None:
    """先找 LDAP_BIND_PASSWORD_<STRATEGY>，再退回 LDAP_BIND_PASSWORD。"""
    key = "LDAP_BIND_PASSWORD_" + "".join(c if c.isalnum() else "_" for c in strategy).upper()
    return os.environ.get(key) or os.environ.get("LDAP_BIND_PASSWORD") or None
