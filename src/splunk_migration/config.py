"""從 .env / 環境變數讀取設定。密碼只存在記憶體，不寫入任何輸出檔。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    pass


def load_env_file(path: str | os.PathLike, *, override: bool = False) -> None:
    """簡易 .env 解析（取代 python-dotenv）。

    支援 KEY=VALUE、# 註解、前後成對的單 / 雙引號、`export ` 前綴、值後面以「 #」開頭的行尾註解。
    不處理跳脫字元，所以 Windows 路徑（C:\\certs\\ca.pem）可以直接寫。
    預設不覆蓋已存在的環境變數。
    """
    for raw in Path(path).read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if key and (override or key not in os.environ):
            os.environ[key] = value


@dataclass(frozen=True)
class Endpoint:
    url: str
    username: str
    password: str
    verify: bool | str  # True / False / CA bundle 路徑
    check_hostname: bool = True  # 驗證憑證時是否比對主機名稱 / IP


@dataclass(frozen=True)
class Settings:
    src: Endpoint
    dst: Endpoint
    expected_src_version: str
    expected_dst_version: str
    lookup_chunk_bytes: int
    kv_batch_size: int
    exports_dir: Path
    skip_steps: frozenset[str] = frozenset()  # import 不處理的步驟，例如 users、auth
    action_map_file: Path = Path("action-map.json")  # alert action 對照檔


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


def _check_hostname(prefix: str, verify: bool | str) -> bool:
    """<PREFIX>_TLS_CHECK_HOSTNAME=false：仍驗證憑證鏈，只略過主機名稱比對。

    給使用 Splunk 預設憑證（CN=SplunkServerDefaultCert、沒有 SAN）又以 IP 連線的情況。
    為了不變成「信任 Windows 裡任何 CA 簽的任何憑證」，必須同時指定 <PREFIX>_CA_BUNDLE。
    """
    check = _truthy(os.environ.get(f"{prefix}_TLS_CHECK_HOSTNAME"), True)
    if not check and verify is True:
        raise ConfigError(
            f"{prefix}_TLS_CHECK_HOSTNAME=false 必須搭配 {prefix}_CA_BUNDLE"
            "（指定新主機的 CA，例如 $SPLUNK_HOME/etc/auth/cacert.pem）"
        )
    return check


def load_settings(env_file: str | os.PathLike | None = ".env") -> Settings:
    if env_file and Path(env_file).is_file():
        load_env_file(env_file)
    src_verify = _verify("SRC", allow_insecure=True)
    src = Endpoint(
        url=_required("SRC_URL"),
        username=_required("SRC_USERNAME"),
        password=_required("SRC_PASSWORD"),
        verify=src_verify,
        check_hostname=_check_hostname("SRC", src_verify),
    )
    dst_verify = _verify("DST", allow_insecure=False)
    dst = Endpoint(
        url=_required("DST_URL"),
        username=_required("DST_USERNAME"),
        password=_required("DST_PASSWORD"),
        verify=dst_verify,
        check_hostname=_check_hostname("DST", dst_verify),
    )
    return Settings(
        src=src,
        dst=dst,
        expected_src_version=os.environ.get("EXPECTED_SRC_VERSION", "8.0.2"),
        expected_dst_version=os.environ.get("EXPECTED_DST_VERSION", "10.6.2.5"),
        lookup_chunk_bytes=int(os.environ.get("LOOKUP_CHUNK_BYTES", "100000")),
        kv_batch_size=int(os.environ.get("KV_BATCH_SIZE", "500")),
        exports_dir=Path(os.environ.get("EXPORTS_DIR", "exports")),
        skip_steps=parse_skip_steps(os.environ.get("SKIP_STEPS", "")),
        action_map_file=Path(os.environ.get("ACTION_MAP_FILE", "action-map.json")),
    )


SKIPPABLE_STEPS = {"users", "auth"}


def parse_skip_steps(value: str) -> frozenset[str]:
    steps = frozenset(s.strip().lower() for s in value.split(",") if s.strip())
    unknown = steps - SKIPPABLE_STEPS
    if unknown:
        raise ConfigError(f"SKIP_STEPS 只能是 {', '.join(sorted(SKIPPABLE_STEPS))}，收到：{', '.join(sorted(unknown))}")
    return steps


def ldap_bind_password(strategy: str) -> str | None:
    """先找 LDAP_BIND_PASSWORD_<STRATEGY>，再退回 LDAP_BIND_PASSWORD。"""
    key = "LDAP_BIND_PASSWORD_" + "".join(c if c.isalnum() else "_" for c in strategy).upper()
    return os.environ.get(key) or os.environ.get("LDAP_BIND_PASSWORD") or None
