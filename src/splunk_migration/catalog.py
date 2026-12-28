"""要搬移的物件類別與匯入順序。

style:
- "conf"   ：configs/conf-<name>，欄位為萬用字元，不做 _new schema 過濾，
              另以來源端 [default] stanza 去除未自訂的繼承值。
- "entity" ：一般 REST 實體，匯入前以目標端 `_new` 的 eai:attributes 過濾欄位。
- "global" ：/services/ 下、沒有 app 命名空間的實體（例如 roles）。

users、auth、lookups、kvstore data 這幾類流程特殊，由 handlers 處理，
在 SPECIAL_STEPS 中定義它們插入的順序。
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Kind:
    name: str
    endpoint: str
    style: str
    order: int
    acl: bool = True
    force_disabled: bool = False
    title: str = ""
    list_params: dict | None = None  # 列表時額外帶的查詢參數


def _conf(name: str) -> str:
    return f"configs/conf-{name}"


KINDS: list[Kind] = [
    # datatype=all：預設只列 event index，加上才會包含 metrics index
    Kind("indexes", "data/indexes", "entity", 10, acl=False, title="Indexes", list_params={"datatype": "all"}),
    Kind("roles", "authorization/roles", "global", 20, acl=False, title="Roles"),
    Kind("props", _conf("props"), "conf", 60, title="props.conf"),
    Kind("transforms", _conf("transforms"), "conf", 61, title="transforms.conf（含 lookup 定義）"),
    Kind("macros", _conf("macros"), "conf", 70, title="Macros"),
    Kind("eventtypes", _conf("eventtypes"), "conf", 71, title="Event types"),
    Kind("tags", _conf("tags"), "conf", 72, title="Tags"),
    Kind("workflow_actions", _conf("workflow_actions"), "conf", 73, title="Workflow actions"),
    Kind("fields", _conf("fields"), "conf", 74, title="fields.conf"),
    Kind("kvstore_collections", "storage/collections/config", "entity", 80, title="KV Store collections"),
    Kind("datamodels", "datamodel/model", "entity", 100, title="Data models"),
    Kind("savedsearches", _conf("savedsearches"), "conf", 110, force_disabled=True, title="Saved searches / Alerts"),
    Kind("views", "data/ui/views", "entity", 120, title="Dashboards"),
    Kind("nav", "data/ui/nav", "entity", 121, title="Navigation"),
    Kind("panels", "data/ui/panels", "entity", 122, title="Prebuilt panels"),
    Kind("inputs", _conf("inputs"), "conf", 130, force_disabled=True, title="Inputs"),
    Kind("outputs", _conf("outputs"), "conf", 140, title="Outputs"),
]

# 特殊流程插入的順序（數字和 KINDS.order 同一個尺度）
SPECIAL_STEPS: dict[str, int] = {
    "auth": 30,
    "users": 40,
    "kvstore_data": 81,
    "lookups": 90,
}

KIND_BY_NAME: dict[str, Kind] = {k.name: k for k in KINDS}

# 內建 index：即使出現在本機設定中也不搬（新主機自己會有）
BUILTIN_INDEXES = {
    "_audit", "_internal", "_introspection", "_telemetry", "_thefishbucket",
    "_metrics", "_metrics_rollup", "_configtracker", "_dsappevent", "_dsclient",
    "_dsphonehome", "_ds", "history", "main", "summary", "splunklogger",
}

# Splunk 隨附的 lookup 檔（每台都有，lookup-table-files 仍標示為 removable）
BUILTIN_LOOKUP_FILES = {"geo_countries.kmz", "geo_us_states.kmz"}

# 由 Splunk 自己產生的 lookup（監控主控台的主機清單等），內容只對原本那台主機有意義
RUNTIME_LOOKUP_APPS = {"splunk_monitoring_console"}

# 內建角色
BUILTIN_ROLES = {"admin", "power", "user", "can_delete", "splunk-system-role", "sc_admin"}

# 內建 app（只用在 app 清單報告中區分「第三方/自訂」）
BUILTIN_APPS = {
    "system", "search", "launcher", "learned", "introspection_generator_addon",
    "splunk_httpinput", "splunk_internal_metrics", "splunk_instrumentation",
    "splunk_monitoring_console", "splunk_archiver", "splunk_metrics_workspace",
    "splunk_secure_gateway", "splunk_rapid_diag", "splunk_assist", "splunk-dashboard-studio",
    "splunk_gdi", "python_upgrade_readiness_app", "alert_logevent", "alert_webhook",
    "appsbrowser", "legacy", "sample_app", "SplunkForwarder", "SplunkLightForwarder",
    "framework", "gettingstarted", "user-prefs", "dmc", "journald_input", "_cluster",
    "splunk_essentials_9_0", "splunk_product_guidance", "search_artifacts_helper",
}

# Splunk 內建的 alert action
BUILTIN_ALERT_ACTIONS = {"email", "script", "rss", "lookup", "summary_index", "populate_lookup", "webhook", "logevent"}
