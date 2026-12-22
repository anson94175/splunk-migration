import csv
from urllib.parse import parse_qs

from splunk_migration.handlers import users
from splunk_migration.results import Results
from splunk_migration.store import write_json

from .conftest import DST, entry, feed

USERS = f"{DST}/services/authentication/users"


def setup_run(tmp_path, records, external=()):
    write_json(tmp_path / "converted" / "users.json", records)
    write_json(tmp_path / "converted" / "users_external.json", list(external))


def u(name, roles=("user",)):
    return {"name": name, "type": "Splunk", "content": {"roles": list(roles), "email": f"{name}@example.com"}}


def test_transform_splits_local_and_external(tmp_path):
    raw, conv = tmp_path / "raw", tmp_path / "conv"
    write_json(raw / "users.json", [
        entry("admin", {"type": "Splunk"}),
        entry("alice", {"type": "Splunk", "roles": ["power"], "email": "a@x", "capabilities": ["x"]}),
        entry("bob", {"type": "LDAP", "roles": ["user"]}),
    ])
    s = users.transform(raw, conv)
    assert s == {"total": 3, "custom": 1, "external": 1}


def test_new_user_must_change_password_on_first_login(router, dst, tmp_path):
    """使用者搬完後，首次登入必須改密碼；暫時密碼只寫進檔案。"""
    setup_run(tmp_path, [u("alice", ["power", "user"])])
    router.get(USERS).respond(json=feed([entry("admin")]))
    create = router.post(USERS).respond(json={})
    res = Results()
    users.import_(dst, tmp_path, res, apply=True, overwrite=False, reset_passwords=False)
    sent = parse_qs(create.calls.last.request.content.decode())
    assert sent["force_change_pass"] == ["1"]
    assert sent["roles"] == ["power", "user"]
    rows = list(csv.reader((tmp_path / "users-temp-passwords.csv").open(encoding="utf-8-sig")))
    assert rows[0] == ["username", "temp_password"]
    assert rows[1][0] == "alice" and rows[1][1] == sent["password"][0] and len(rows[1][1]) >= 20


def test_existing_user_not_reset_on_rerun(router, dst, tmp_path):
    """演練後再次匯入：已存在的帳號不重設密碼。"""
    setup_run(tmp_path, [u("alice")])
    router.get(USERS).respond(json=feed([entry("alice")]))
    update = router.post(f"{USERS}/alice").respond(json={})

    res = Results()
    users.import_(dst, tmp_path, res, apply=True, overwrite=False, reset_passwords=False)
    assert res.items[0]["action"] == "skipped_exists" and not update.called

    res = Results()
    users.import_(dst, tmp_path, res, apply=True, overwrite=True, reset_passwords=False)
    sent = parse_qs(update.calls.last.request.content.decode())
    assert "password" not in sent and sent["email"] == ["alice@example.com"]
    assert not (tmp_path / "users-temp-passwords.csv").exists()


def test_reset_passwords_flag(router, dst, tmp_path):
    setup_run(tmp_path, [u("alice")])
    router.get(USERS).respond(json=feed([entry("alice")]))
    update = router.post(f"{USERS}/alice").respond(json={})
    res = Results()
    users.import_(dst, tmp_path, res, apply=True, overwrite=True, reset_passwords=True)
    sent = parse_qs(update.calls.last.request.content.decode())
    assert sent["force_change_pass"] == ["1"] and sent["password"]


def test_dry_run_issues_no_passwords(router, dst, tmp_path):
    setup_run(tmp_path, [u("alice")], [{"name": "bob", "type": "LDAP", "content": {}}])
    router.get(USERS).respond(json=feed([]))
    res = Results()
    users.import_(dst, tmp_path, res, apply=False, overwrite=False, reset_passwords=False)
    assert [i["action"] for i in res.items] == ["planned_create", "skipped_external"]
    assert not (tmp_path / "users-temp-passwords.csv").exists()
