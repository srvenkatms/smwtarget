import pytest

import setup_runner_app as setup


@pytest.mark.parametrize("query", [
    {},
    {"state": ["other"], "code": ["a" * 40]},
    {"state": ["expected", "other"], "code": ["a" * 40]},
    {"state": ["expected"], "code": ["a" * 40, "b" * 40]},
    {"state": ["expected"], "code": ["not-a-code"]},
])
def test_app_callback_rejects_missing_foreign_or_ambiguous_state_and_codes(query):
    with pytest.raises(ValueError):
        setup.callback_code(query, "expected")


def test_app_callback_accepts_only_the_exact_session_state_and_one_time_code():
    assert setup.callback_code({"state": ["expected"], "code": ["a" * 40]}, "expected") == "a" * 40


@pytest.mark.parametrize("mutation", [
    {"account": {"id": 123}},
    {"repository_selection": "all"},
    {"permissions": {**setup.PERMISSIONS, "contents": "write"}},
    {"suspended_at": "2026-11-20T00:00:00Z"},
])
def test_app_installation_refuses_foreign_account_all_repositories_or_excess_access(mutation):
    installation = {"id": 1, "account": {"id": setup.OWNER_ID},
                    "repository_selection": "selected", "permissions": setup.PERMISSIONS,
                    "suspended_at": None}
    with pytest.raises(ValueError):
        setup.validate_installation([{**installation, **mutation}])


def test_actual_installation_scope_is_checked_before_creating_an_admin_token_or_writing_secrets(monkeypatch):
    installation = {"id": 1, "account": {"id": setup.OWNER_ID},
                    "repository_selection": "selected", "permissions": setup.PERMISSIONS,
                    "suspended_at": None}
    calls = []

    def github(method, path, token=None, body=None):
        calls.append((method, path, body))
        if path.startswith("/app/installations?"):
            return [installation]
        if method == "POST":
            assert body == {"permissions": {"metadata": "read"}}
            return {"token": "test-inventory-token"}
        if path.startswith("/installation/repositories?"):
            return {"total_count": 2, "repositories": [{"id": setup.REPO_ID}, {"id": 123}]}
        assert method == "DELETE" and token == "test-inventory-token"

    monkeypatch.setattr(setup, "jwt", lambda app: "test-jwt")
    monkeypatch.setattr(setup, "github", github)
    monkeypatch.setattr(setup, "command", lambda *args: pytest.fail("No credential writes allowed"))
    with pytest.raises(ValueError, match="actual App installation"):
        setup.finish({})
    assert calls[-1][:2] == ("DELETE", "/installation/token")
    assert sum(method == "POST" for method, _, _ in calls) == 1


def test_verified_single_repo_app_uses_stdin_for_its_key_and_revokes_both_test_tokens(monkeypatch):
    installation = {"id": 1, "account": {"id": setup.OWNER_ID},
                    "repository_selection": "selected", "permissions": setup.PERMISSIONS,
                    "suspended_at": None}
    calls = []

    def github(method, path, token=None, body=None):
        calls.append((method, path, token, body))
        if path.startswith("/app/installations?"):
            return [installation]
        if method == "POST":
            if body["permissions"] == {"metadata": "read"}:
                assert "repository_ids" not in body
                return {"token": "test-inventory"}
            assert body == {"repository_ids": [setup.REPO_ID], "permissions": setup.PERMISSIONS}
            return {"token": "test-admin"}
        if path.startswith("/installation/repositories?"):
            return {"total_count": 1, "repositories": [{"id": setup.REPO_ID}]}
        if path.endswith("/actions/runners?per_page=1"):
            assert token == "test-admin"
            return {"runners": []}
        assert method == "DELETE"

    writes = []

    def command(args, value=None):
        assert "test-private-key" not in args
        if "list" in args:
            return "[]"
        writes.append((args, value))
        return ""

    monkeypatch.setattr(setup, "jwt", lambda app: "test-jwt")
    monkeypatch.setattr(setup, "github", github)
    monkeypatch.setattr(setup, "command", command)
    setup.finish({"id": 123, "pem": "test-private-key", "slug": "test-app"})
    assert [call[2] for call in calls if call[0] == "DELETE"] == ["test-inventory", "test-admin"]
    assert [(args[1:4], value) for args, value in writes] == [
        (["secret", "set", "TARGET_RUNNER_APP_KEY"], "test-private-key"),
        (["variable", "set", "TARGET_RUNNER_APP_ID"], "123"),
    ]
