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
