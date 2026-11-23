import io
import json
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

import pytest

import azure_credentials
import environment
import lifecycle


def test_local_sdk_credential_uses_only_subscription_after_context_validation(monkeypatch):
    calls = []
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(lifecycle, "context", lambda: calls.append("scoped-context"))
    monkeypatch.setattr(azure_credentials, "AzureCliCredential", lambda **kwargs: calls.append(kwargs))
    azure_credentials.credential()
    assert calls == ["scoped-context", {"subscription": lifecycle.SUBSCRIPTION}]


def test_owner_bound_sdk_credential_renews_each_assertion_without_cli_token_refresh(monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("AZURE_CLIENT_ID", "approved-client")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL",
                       "https://pipelines.actions.githubusercontent.com/job/idtoken?api-version=2&audience=old")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "job-request-credential")
    monkeypatch.setattr(lifecycle, "context", lambda: {
        "user": {"type": "servicePrincipal", "name": "approved-client"}})
    calls = []
    monkeypatch.setattr(environment, "authorize_github", lambda: calls.append("owner-checked"))
    monkeypatch.setattr(azure_credentials, "ClientAssertionCredential", lambda *args: args)
    monkeypatch.setattr(azure_credentials, "AzureCliCredential", lambda **kwargs: pytest.fail("No CLI fallback"))
    tokens = iter(("fresh.one.assertion", "fresh.two.assertion"))
    def request(req, timeout):
        assert timeout == 30
        assert req.headers["Authorization"] == "Bearer job-request-credential"
        assert parse_qs(urlsplit(req.full_url).query) == {
            "api-version": ["2"], "audience": ["api://AzureADTokenExchange"]}
        return io.StringIO(json.dumps({"value": next(tokens)}))
    monkeypatch.setattr(azure_credentials, "urlopen", request)
    tenant, client, callback = azure_credentials.credential()
    assert (tenant, client) == (lifecycle.TENANT, "approved-client")
    assert calls == ["owner-checked"]
    assert callback() == "fresh.one.assertion"
    assert callback() == "fresh.two.assertion"


def test_sdk_federation_cannot_switch_the_logged_in_application(monkeypatch):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("AZURE_CLIENT_ID", "different-client")
    monkeypatch.setattr(lifecycle, "context", lambda: {
        "user": {"type": "servicePrincipal", "name": "approved-client"}})
    monkeypatch.setattr(environment, "authorize_github", lambda: None)
    monkeypatch.setattr(azure_credentials, "ClientAssertionCredential",
                        lambda *args: pytest.fail("No identity switch"))
    with pytest.raises(ValueError, match="same explicitly scoped"):
        azure_credentials.credential()


@pytest.mark.parametrize("endpoint", [
    "http://pipelines.actions.githubusercontent.com/idtoken",
    "https://pipelines.actions.githubusercontent.com.attacker.invalid/idtoken",
    "https://user@pipelines.actions.githubusercontent.com/idtoken",
    "https://pipelines.actions.githubusercontent.com:8443/idtoken",
])
def test_assertion_renewal_refuses_untrusted_endpoints(monkeypatch, endpoint):
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", endpoint)
    monkeypatch.setattr(azure_credentials, "urlopen", lambda *a, **k: pytest.fail("No credential sent"))
    with pytest.raises(ValueError, match="endpoint"):
        azure_credentials.github_assertion()


def test_assertion_failure_does_not_expose_request_credentials_or_url(monkeypatch):
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://pipelines.actions.githubusercontent.com/private")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "private-credential")
    def failure(*args, **kwargs):
        raise URLError("private-credential in private request")
    monkeypatch.setattr(azure_credentials, "urlopen", failure)
    with pytest.raises(RuntimeError, match="transport error") as error:
        azure_credentials.github_assertion()
    assert "private" not in str(error.value)
