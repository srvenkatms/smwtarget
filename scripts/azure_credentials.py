"""Scoped SDK credentials with renewable, owner-bound Actions federation."""
import json
import os
from urllib.error import URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from azure.identity import AzureCliCredential, ClientAssertionCredential

import lifecycle


def github_assertion():
    endpoint = urlsplit(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"])
    if (endpoint.scheme != "https" or not endpoint.hostname
            or not endpoint.hostname.endswith(".actions.githubusercontent.com")
            or endpoint.port not in (None, 443) or endpoint.username or endpoint.password or endpoint.fragment):
        raise ValueError("Unexpected GitHub Actions OIDC request endpoint")
    query = [(key, value) for key, value in parse_qsl(endpoint.query) if key != "audience"]
    query.append(("audience", "api://AzureADTokenExchange"))
    url = urlunsplit(endpoint._replace(query=urlencode(query)))
    request = Request(url, headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    try:
        with urlopen(request, timeout=30) as response:
            assertion = json.load(response)["value"]
    except URLError as error:
        raise RuntimeError(f"GitHub OIDC renewal failed ({getattr(error, 'code', 'transport error')})") from None
    if not isinstance(assertion, str) or len(assertion.split(".")) != 3:
        raise ValueError("GitHub OIDC renewal returned an invalid assertion")
    return assertion


def credential():
    account = lifecycle.context()
    if os.environ.get("GITHUB_ACTIONS") == "true":
        from environment import authorize_github
        authorize_github()
        client = os.environ["AZURE_CLIENT_ID"]
        if (account.get("user", {}).get("type") != "servicePrincipal"
                or account["user"]["name"].casefold() != client.casefold()):
            raise ValueError("SDK federation must use the same explicitly scoped Azure login identity")
        return ClientAssertionCredential(lifecycle.TENANT, client, github_assertion)
    # Azure CLI rejects --tenant combined with --subscription. context() already
    # verifies both before this subscription-specific credential can be used.
    return AzureCliCredential(subscription=lifecycle.SUBSCRIPTION)
