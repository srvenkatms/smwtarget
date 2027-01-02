from html.parser import HTMLParser
from types import SimpleNamespace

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


def test_investigations_keep_manual_ids_and_filters_out_of_the_case_first_workflow(portal):
    class Structure(HTMLParser):
        def __init__(self):
            super().__init__()
            self.parents, self.nodes = [], {}

        def handle_starttag(self, tag, attributes):
            attrs = dict(attributes)
            if attrs.get("id"):
                self.nodes[attrs["id"]] = (attrs, list(self.parents))
            if tag in ("details", "section", "form"):
                self.parents.append((tag, attrs))

        def handle_endtag(self, tag):
            if tag in ("details", "section", "form"):
                assert self.parents[-1][0] == tag
                self.parents.pop()

    client, _, _ = portal
    client.application.config["CYBER_REVIEW_ENABLED"] = True
    parsed = Structure()
    parsed.feed(client.get("/", base_url=settings().origin).get_data(as_text=True))
    for identifier in ("investigation-state", "investigation-source", "investigation-since", "investigation-until"):
        assert any(tag == "details" and "open" not in attrs for tag, attrs in parsed.nodes[identifier][1])
    assert not any(tag == "details" for tag, _ in parsed.nodes["investigation-search"][1])
    assert any(attrs.get("id") == "cyber-advanced" for _, attrs in parsed.nodes["cyber-case-id"][1])
    assert not any(attrs.get("id") == "cyber-advanced" for _, attrs in parsed.nodes["cyber-review-form"][1])
    assert "hidden" in parsed.nodes["cyber-case-workspace"][0]
    assert "open" not in parsed.nodes["cyber-advanced"][0]


@pytest.mark.parametrize("security", [False, True])
def test_root_has_one_primary_navigation_and_all_unique_views_in_context_not_a_sidebar(portal, security):
    class Context(HTMLParser):
        def __init__(self):
            super().__init__()
            self.nav = None
            self.tools = False
            self.controls, self.tool_controls = [], []
            self.primary_count = 0

        def handle_starttag(self, tag, attributes):
            attrs = dict(attributes)
            if tag == "nav":
                self.primary_count += attrs.get("aria-label") == "Main navigation"
                self.nav = attrs.get("id")
            if tag == "details" and attrs.get("id") == "evidence-tools":
                self.tools = True
            if tag == "button" and self.nav == "evidence-navigation":
                self.controls.append(attrs["id"])
                if self.tools:
                    self.tool_controls.append(attrs["id"])

        def handle_endtag(self, tag):
            if tag == "nav":
                self.nav = None
            if tag == "details":
                self.tools = False

    client, _, _ = portal
    client.application.config["CYBER_REVIEW_ENABLED"] = security
    content = client.get("/", base_url=settings().origin).get_data(as_text=True)
    parsed = Context()
    parsed.feed(content)
    assert parsed.primary_count == 1
    assert 'class="sidebar"' not in content
    assert parsed.controls == ["signals-tab", "process-tab", "security-tab", "iq-tab", "knowledge-tab", "case-tab"]
    assert parsed.tool_controls == ["iq-tab", "knowledge-tab", "case-tab"]
    assert 'id="dashboard-tab"' not in content and 'id="investigations-tab"' not in content
    assert 'href="#main-content"' in content


@pytest.mark.parametrize("cloud,security,base", [
    (False, False, ""), (True, False, "/administration"), (True, True, "/administration"),
])
@pytest.mark.parametrize("route,current", [("/", "setup"), ("/simulation", "simulation")])
def test_setup_and_hosted_simulation_preserve_navigation_on_every_destination(store, cloud, security, base, route, current):
    app = create_admin_app(settings(), store, {ACTOR: {"utility-01": ["view"]}},
                           cloud_drafts=cloud, base_path=base,
                           cyber_review_enabled=security)
    response = app.test_client().get(route, base_url=settings().origin)
    assert response.status_code == 200
    nav = Navigation(response.get_data(as_text=True))
    expected = ([("/#dashboard", "Dashboard")] if cloud else []) + [(base + "/", "Utility Setup")]
    if security or cloud:
        expected.append(("/cases/", "Cases & Investigations"))
    expected += [("/utilities/utility-sync/#signals", "Evidence & Signals"),
                 (base + "/simulation", "Simulation (opens in a new tab)\u2197")]
    assert [(link["href"], link["text"]) for link in nav.links] == expected
    active = base + ("/" if current == "setup" else "/simulation")
    assert [link["href"] for link in nav.links if link.get("aria-current") == "page"] == [active]
    assert nav.links[-1]["target"] == "_blank"
    assert nav.links[-1]["rel"] == "noopener noreferrer"
    assert not nav.buttons
    assert nav.session_buttons == (["sign-in", "sign-out"] if current == "setup" else [])


@pytest.mark.parametrize("procedures", [False, True])
def test_setup_exposes_independent_review_destinations_without_hiding_unavailable_capabilities(procedures):
    app = create_admin_app(settings(), SimpleNamespace(publication_enabled=True),
                           {ACTOR: {"utility-01": ["view"]}}, cloud_drafts=True, cloud_publication=True,
                           procedures=object() if procedures else None, base_path="/administration")
    content = app.test_client().get("/", base_url=settings().origin).get_data(as_text=True)
    assert 'href="#publication">6. Review &amp; publish plant settings</a>' in content
    assert content.count('href="#procedure-library"') == 2
    for step, identifier in ((6, "publication"), (7, "procedure-library")):
        section = content.split(f'<section id="{identifier}"', 1)[1].split("</section>", 1)[0]
        tag = section.split(">", 1)[0]
        assert "hidden" in tag and 'tabindex="-1"' in tag
        assert f'<p class="step">STEP {step}</p>' in section
    assert 'id="publication-heading">Review &amp; publish plant settings</h2>' in content
    assert 'id="procedure-heading">Review &amp; publish operating procedures</h2>' in content
    assert "separate library below" not in content
    assert ('id="procedure-controls" hidden' in content) == procedures
    assert ('src="/administration/static/procedure_library.js"' in content) == procedures
    assert ("Operating procedure management is not enabled in this environment." in content) == (not procedures)
    assert 'id="procedure-menu"' in content
    assert 'id="publication-state"' in content and 'id="procedure-status"' in content
    assert "STEP 8" not in content
    assert 'aria-describedby="save-help">Save plant settings draft</button>' in content
    assert "including selected plant context and linked procedure references." in content
    assert "It does not approve or publish settings or procedures, or activate monitoring." in content
    assert "<h2>Link published operating procedures</h2>" in content
    assert "Not required. Use this when plant settings need a published procedure reference." in content
    assert "<h2>Settings file backup &amp; restore</h2>" in content
    assert "Opening a valid backup for this utility replaces the form values, including unsaved edits." in content
    assert "Optional: link" not in content and "Optional: backup" not in content
    assert ('id="procedure-receipt" aria-label="Saved procedure status"' in content) == procedures
    assert ("Technical details: identity, hashes and saved receipt" in content) == procedures
    assert ('id="procedure-link" href="#procedure-links" hidden' in content) == procedures


@pytest.mark.parametrize("security", [False, True])
def test_sync_navigation_marks_only_scoped_evidence_and_retains_scoped_generation_link(portal, security):
    client, _, _ = portal
    client.application.config["CYBER_REVIEW_ENABLED"] = security
    response = client.get("/utilities/utility-sync/", base_url=settings().origin)
    assert response.status_code == 200
    content = response.get_data(as_text=True)
    nav = Navigation(content)
    assert [link["href"] for link in nav.links if link.get("aria-current") == "page"] == [
        "/utilities/utility-sync/#signals"]
    assert not any(link["href"] == "/#investigations" for link in nav.links)
    assert any(link["href"] == "/utilities/utility-sync/#dashboard" for link in nav.links)
    assert any(link["href"] == "/cases/?utilityId=utility-sync" for link in nav.links)
    assert [link["href"] for link in nav.links if link["text"] == "Utility Setup"] == ["/administration/"]
    assert 'href="/administration/simulation?utilityId=utility-sync"' in content
    assert not nav.buttons and nav.session_buttons == ["sync-signin", "sync-signout"]
    assert "<span>Synthetic data</span>" in content
    assert "Real accelerator processing of labelled synthetic input." not in content
    assert "Utility Setup has a separate configuration utility selection." not in content
    assert "Checking the existing shared WaterGuard session." not in content
    assert 'aria-live="polite">Checking sign-in...</p>' in content
    assert "Native security sources are not configured for Utility-Sync." in content


@pytest.mark.parametrize("enabled,sync_enabled", [(False, False), (True, False), (True, True)])
@pytest.mark.parametrize("security", [False, True])
def test_dashboard_has_same_main_navigation_with_independent_feature_gates(portal, enabled, sync_enabled, security):
    client, _, _ = portal
    client.application.config.update(UTILITY_ADMIN_ENABLED=enabled, UTILITY_SYNC_SERVICES=sync_enabled,
                                     CYBER_REVIEW_ENABLED=security)
    content = client.get("/", base_url=settings().origin).get_data(as_text=True)
    nav = Navigation(content)
    destinations = [link["href"] for link in nav.links]
    assert destinations[0] == "/#dashboard"
    assert ("/administration/" in destinations) == enabled
    assert "/#signals" in destinations
    assert "/utilities/utility-sync/#signals" not in destinations
    assert ("/administration/simulation?utilityId=utility-demo-001" in destinations) == enabled
    assert "/cases/?utilityId=utility-demo-001" in destinations
    assert [link["href"] for link in nav.links if link.get("aria-current") == "page"] == ["/#dashboard"]
    assert not nav.buttons and nav.session_buttons == ["sign-in", "sign-out"]
    assert 'src="/static/primary_navigation.js"' in content
    assert client.get("/static/primary_navigation.css", base_url=settings().origin).status_code == 200
    assert client.get("/static/primary_navigation.js", base_url=settings().origin).status_code == 200


def test_unconfigured_dashboard_does_not_advertise_disabled_primary_destinations(portal):
    client, _, _ = portal
    for key in ("UTILITY_ADMIN_ENABLED", "UTILITY_SYNC_SERVICES", "CYBER_REVIEW_ENABLED"):
        client.application.config.pop(key, None)
    content = client.get("/", base_url=settings().origin).get_data(as_text=True)
    assert [link["href"] for link in Navigation(content).links] == [
        "/#dashboard", "/cases/?utilityId=utility-demo-001", "/#signals"]


def test_monitoring_dashboard_separates_coverage_and_concerns_before_any_authorized_query(portal):
    client, _, _ = portal
    content = client.get("/", base_url=settings().origin).get_data(as_text=True)
    assert '<h1 id="view-title">Dashboard</h1>' in content
    assert 'id="dashboard-panel"' in content and 'id="signals-panel" aria-label="Recent plant monitoring" hidden' in content
    assert "Utility: utility-demo-001. Concern window: past 15 minutes." in content
    assert "<h2>Plant monitoring coverage</h2>" in content
    assert "<h2>Plant concerns requiring review</h2>" in content
    assert "No concern query for this session/window." in content
    assert 'id="signals-coverage-state" class="signals-state" role="status">Not checked' in content
    assert "No recorded concerns does not mean normal operation." in content
    assert "Reported status and limitations" in content
    assert "Concerns, not a log dump" not in content
    assert "No concerns recorded in this window." not in content
    assert "Plant concerns" in content and "operations-concerns" in content
    assert '<select id="utility-select" disabled>' in content
    assert "Utility ID: <code>utility-demo-001</code>" in content


@pytest.mark.parametrize("route", ["/", "/utilities/utility-sync/"])
@pytest.mark.parametrize("security", [False, True])
def test_operations_dashboard_preserves_scope_and_truthful_unavailable_sources(portal, route, security):
    client, _, _ = portal
    client.application.config["CYBER_REVIEW_ENABLED"] = security
    response = client.get(route, base_url=settings().origin)
    assert response.status_code == 200
    content = response.get_data(as_text=True)
    section = content.split('<section class="operations-dashboard"', 1)[1].split("</section>", 1)[0]
    assert "Operations overview" in section
    assert "Incidents &amp; retained concerns" in section
    assert "Security alerts by source" in section
    source_notice = "<p>Native security sources are not configured for Utility-Sync.</p>"
    if route == "/utilities/utility-sync/":
        assert source_notice in section
        assert content.count(source_notice) == 1
        assert source_notice not in content.split("</header>", 1)[0]
    else:
        assert source_notice not in content
    for useful in ("concerns", "status", "refresh", "window", "cases", "coverage",
                   "feeds", "agents", "trend", "review", "pending", "security-count", "security-sources",
                   "security-status", "security-coverage"):
        assert f'id="operations-{useful}"' in section
    kpis = section.split('class="operations-kpis">', 1)[1].split("</div>", 1)[0]
    assert kpis.count("<strong") == 6
    assert "Separately authorized, bounded alert inventory" in section
    assert "evidence logs are not an authoritative alert inventory" not in section
    assert "Windows &amp; Linux hosts <span>Not established</span>" not in section
    assert "No outflow tag in this evidence contract" in section
    assert "individual agent runs, findings or validation rates" in section
    utility = "utility-sync" if route != "/" else "utility-demo-001"
    assert f'href="/cases/?utilityId={utility}"' in section
    assert 'href="/#investigations"' not in section
    assert "0 incidents" not in section and "0 recorded incidents" not in section
    assert "/static/operations_dashboard.js" in content


def test_dashboard_explanations_are_inside_closed_details_not_normal_cards(portal):
    client, _, _ = portal
    content = client.get("/", base_url=settings().origin).text
    section = content.split('<section class="operations-dashboard"', 1)[1].split("</section>", 1)[0]

    class NormalText(HTMLParser):
        def __init__(self):
            super().__init__()
            self.depth, self.visible = 0, []

        def handle_starttag(self, tag, attrs):
            if tag == "details":
                assert "open" not in dict(attrs)
                self.depth += 1

        def handle_endtag(self, tag):
            if tag == "details":
                self.depth -= 1

        def handle_data(self, text):
            if not self.depth:
                self.visible.append(text)

    parser = NormalText()
    parser.feed(section)
    normal = " ".join(parser.visible)
    for prose in ("not a health verdict", "not proof of health", "independent of the case",
                  "No outflow tag", "not individual agent runs", "bounded alert inventory"):
        assert prose not in normal
    for name in ("process-status", "process-coverage", "evidence-coverage", "tank-note", "security-count-note"):
        assert f'id="operations-{name}"' in section
