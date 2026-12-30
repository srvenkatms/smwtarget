from html.parser import HTMLParser

import pytest

from target.utility_admin import create_admin_app
from test_evidence import ACTOR, settings
from test_evidence_api import portal
from test_utility_configuration import store


class Navigation(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.inside = False
        self.links, self.buttons, self.session_buttons = [], [], []
        self.link = None
        self.feed(content)

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "nav" and attrs.get("aria-label") == "Main navigation":
            self.inside = True
        if tag == "a" and self.inside:
            self.link = {**attrs, "text": ""}
            self.links.append(self.link)
        if tag == "button":
            if self.inside:
                self.buttons.append(attrs)
            if attrs.get("id") in ("sign-in", "sign-out", "sync-signin", "sync-signout"):
                self.session_buttons.append(attrs["id"])

    def handle_data(self, text):
        if self.link is not None:
            self.link["text"] += text

    def handle_endtag(self, tag):
        if tag == "nav":
            self.inside = False
        if tag == "a":
            self.link = None


@pytest.mark.parametrize("cloud,security,base", [
    (False, False, ""), (True, False, "/administration"), (True, True, "/administration"),
])
def test_setup_navigation_preserves_destinations_visibility_session_and_local_base(store, cloud, security, base):
    app = create_admin_app(settings(), store, {ACTOR: {"utility-01": ["view"]}},
                           cloud_drafts=cloud, base_path=base,
                           cyber_review_enabled=security)
    response = app.test_client().get("/", base_url=settings().origin)
    assert response.status_code == 200
    nav = Navigation(response.get_data(as_text=True))
    expected = ([("/", "Dashboard")] if cloud else []) + [(base + "/", "Utility Setup")]
    if security:
        expected.append(("/#investigations", "Security Investigations"))
    expected += [("/utilities/utility-sync/", "Evidence & Signals"),
                 (base + "/simulation", "Simulation (opens in a new tab)\u2197")]
    assert [(link["href"], link["text"]) for link in nav.links] == expected
    assert [link["href"] for link in nav.links if link.get("aria-current") == "page"] == [base + "/"]
    assert nav.links[-1]["target"] == "_blank"
    assert nav.links[-1]["rel"] == "noopener noreferrer"
    assert not nav.buttons and nav.session_buttons == ["sign-in", "sign-out"]


@pytest.mark.parametrize("security", [False, True])
def test_sync_navigation_marks_only_scoped_evidence_and_retains_scoped_generation_link(portal, security):
    client, _, _ = portal
    client.application.config["CYBER_REVIEW_ENABLED"] = security
    response = client.get("/utilities/utility-sync/", base_url=settings().origin)
    assert response.status_code == 200
    content = response.get_data(as_text=True)
    nav = Navigation(content)
    assert [link["href"] for link in nav.links if link.get("aria-current") == "page"] == [
        "/utilities/utility-sync/"]
    assert any(link["href"] == "/#investigations" for link in nav.links) == security
    assert [link["href"] for link in nav.links if link["text"] == "Utility Setup"] == ["/administration/"]
    assert 'href="/administration/simulation?utilityId=utility-sync"' in content
    assert not nav.buttons and nav.session_buttons == ["sync-signin", "sync-signout"]


@pytest.mark.parametrize("enabled", [False, True])
def test_dashboard_navigation_retains_feature_gates_and_destinations(portal, enabled):
    client, _, _ = portal
    client.application.config.update(UTILITY_ADMIN_ENABLED=enabled, UTILITY_SYNC_SERVICES=enabled)
    content = client.get("/", base_url=settings().origin).get_data(as_text=True)
    assert ('href="/administration/">Utility Setup</a>' in content) == enabled
    assert ('href="/utilities/utility-sync/">Evidence &amp; Signals (Utility-Sync)</a>' in content) == enabled
    assert ('href="/administration/simulation"' in content) == enabled
