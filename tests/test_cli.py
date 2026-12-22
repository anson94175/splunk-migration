import pytest

from splunk_migration.cli import main
from splunk_migration.config import ConfigError, load_env_file, load_settings
from splunk_migration.report import import_report, verify_report
from splunk_migration.results import Results
from splunk_migration.store import write_json

from .conftest import entry

ENV = {
    "SRC_URL": "https://src:8089", "SRC_USERNAME": "a", "SRC_PASSWORD": "b", "SRC_VERIFY_TLS": "false",
    "DST_URL": "https://dst:8089", "DST_USERNAME": "a", "DST_PASSWORD": "b",
}


@pytest.fixture
def env(monkeypatch, tmp_path):
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("EXPORTS_DIR", str(tmp_path / "exports"))
    return tmp_path


def test_env_file_parser(tmp_path, monkeypatch):
    """取代 python-dotenv：註解、引號、Windows 路徑、不覆蓋既有環境變數。"""
    f = tmp_path / ".env"
    f.write_text(
        "\ufeff# 註解\n"
        "\n"
        "SM_A=plain\n"
        'SM_B="has # hash"\n'
        "SM_C='single'\n"
        "SM_D=value # 行尾註解\n"
        r"SM_E=C:\certs\ca.pem" "\n"
        "export SM_F=exported\n"
        "SM_KEEP=from-file\n"
        "not a pair\n",
        encoding="utf-8",
    )
    for k in ("SM_A", "SM_B", "SM_C", "SM_D", "SM_E", "SM_F"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SM_KEEP", "from-env")
    load_env_file(f)
    import os
    assert os.environ["SM_A"] == "plain"
    assert os.environ["SM_B"] == "has # hash"
    assert os.environ["SM_C"] == "single"
    assert os.environ["SM_D"] == "value"
    assert os.environ["SM_E"] == r"C:\certs\ca.pem"
    assert os.environ["SM_F"] == "exported"
    assert os.environ["SM_KEEP"] == "from-env"
    for k in ("SM_A", "SM_B", "SM_C", "SM_D", "SM_E", "SM_F"):
        monkeypatch.delenv(k, raising=False)


def test_destination_must_verify_tls(env, monkeypatch):
    """新主機一定要驗證 TLS；舊主機可以關閉。"""
    assert load_settings(None).src.verify is False
    monkeypatch.setenv("DST_VERIFY_TLS", "false")
    with pytest.raises(ConfigError):
        load_settings(None)


def test_skip_hostname_check_requires_ca_bundle(env, monkeypatch, tmp_path):
    """DST_TLS_CHECK_HOSTNAME=false 只略過名稱比對，且必須指定 CA，避免變成信任任何 CA。"""
    assert load_settings(None).dst.check_hostname is True
    monkeypatch.setenv("DST_TLS_CHECK_HOSTNAME", "false")
    with pytest.raises(ConfigError, match="DST_CA_BUNDLE"):
        load_settings(None)
    ca = tmp_path / "cacert.pem"
    ca.write_text("dummy", encoding="utf-8")
    monkeypatch.setenv("DST_CA_BUNDLE", str(ca))
    s = load_settings(None)
    assert s.dst.verify == str(ca) and s.dst.check_hostname is False


def test_missing_setting_is_reported(env, monkeypatch, capsys):
    monkeypatch.delenv("SRC_PASSWORD")
    assert main(["--env", "nonexistent.env", "check"]) == 2
    assert "SRC_PASSWORD" in capsys.readouterr().out


def test_transform_command_writes_bom_report(env):
    run = env / "exports" / "20261222-100000"
    raw = run / "raw"
    write_json(raw / "_meta.json", {"source_version": "8.0.2", "source_server": "old"})
    write_json(raw / "apps.json", [entry("TA-nix", {"label": "Unix", "version": "5.0"}), entry("search")])
    write_json(raw / "views.json", [entry("d1", {"eai:data": "<html>x</html>"})])
    write_json(raw / "users.json", [])

    assert main(["--env", "nonexistent.env", "transform"]) == 0
    data = (run / "report.md").read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")
    text = data.decode("utf-8-sig")
    assert "TA-nix" in text and "| search |" not in text
    assert "HTML dashboard" in text


def test_read_json_accepts_bom(tmp_path):
    from splunk_migration.store import read_json

    p = tmp_path / "x.json"
    p.write_bytes(b"\xef\xbb\xbf" + b'[{"name": "a"}]')
    assert read_json(p) == [{"name": "a"}]


def test_reset_passwords_requires_overwrite(env, capsys):
    assert main(["--env", "nonexistent.env", "import", "--reset-passwords"]) == 2


def test_reports_render():
    res = Results()
    res.add("views", "search/d1", "created", dropped=["isDashboard"])
    res.add("views", "x/d2", "error", "HTTP 400 | bad")
    md = import_report(res, apply=True, overwrite=False)
    assert "已建立 1" in md and "isDashboard" in md and "HTTP 400 \\| bad" in md
    v = verify_report({"views": {"source": 2, "present": 1, "missing": ["search/d2"], "target_only": ["search/old"]},
                       "kvstore_counts": {"items": [{"collection": "search/a", "source": 3, "target": 3}]}})
    assert "目標端缺少" in v and "只存在目標端" in v and "✔" in v
