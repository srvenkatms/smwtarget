from pathlib import Path

import preview_evidence


def test_preview_is_disconnected_and_cannot_be_confused_with_a_cloud_query(tmp_path):
    result = preview_evidence.render(tmp_path / "preview.html")
    html = Path(result).read_text(encoding="utf-8")
    assert "OFFLINE FIXTURE PREVIEW / NOT DEPLOYED / NO AZURE QUERIES / SIGN-IN DISABLED" in html
    assert "  initialize();" not in html
    assert 'el("sign-in").disabled = true' in html
    assert "OfflineFixture" in html
    assert "offline-fixture-not-a-real-operator" in html
    assert '"status": "queried"' not in html
    assert '<script src="/static/evidence.js"' not in html


def test_impact_layout_fixture_remains_disconnected_unreviewed_and_cannot_prepare_live_cases(tmp_path):
    result = preview_evidence.render(tmp_path / "impact.html", impact_draft=True)
    html = Path(result).read_text(encoding="utf-8")
    assert "OFFLINE IMPACT FIXTURE / NO CLOUD RETRIEVAL / NO REVIEW / NOT DEPLOYED" in html
    assert "  initialize();" not in html
    assert "Generated locally for layout verification" in html
    assert '"approvalVerified": false' in html and '"confirmedUtilityImpact": false' in html
    assert "offline-fixture-not-a-real-operator" not in html.split("draftPacket = ")[-1]
    assert "accessToken =" not in html.split("  render(")[-1]
