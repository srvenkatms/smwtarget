import pytest
import re

from preview_operations import create_preview, UTILITIES


@pytest.fixture
def preview():
    return create_preview().test_client()


def read(client, path):
    return client.get(path, base_url="http://127.0.0.1:8846", environ_base={"REMOTE_ADDR": "127.0.0.1"})


def test_preview_uses_production_controller_template_and_minimized_scoped_fixture_reads(preview):
    html = read(preview, "/").text
    assert "FICTIONAL LOCAL FIXTURES / NOT DEPLOYED" in html
    assert "/static/evidence.js" in html and "/static/operations_dashboard.js" in html
    assert "Operations overview" in html and "{{" not in html
    for asset in re.findall(r'(?:src|href)="(/static/[^"]+)"', html):
        result = read(preview, asset)
        assert result.status_code == 200, asset
        assert result.mimetype in (("text/css",) if asset.endswith(".css") else
                                   ("text/javascript", "application/javascript")), asset
    assert read(preview, "/portal-config").json["authMode"] == "server-session"
    for utility in UTILITIES:
        cases = read(preview, f"/api/utilities/{utility}/monitoring-cases")
        assert cases.status_code == 200 and cases.json["caseCount"] == 4
        assert cases.json["utilityId"] == utility
        assert "FICTIONAL recorded review" not in cases.text
        evidence = read(preview, f"/api/utilities/{utility}/evidence?windowMinutes=60")
        assert evidence.status_code == 200 and evidence.json["process"]["utilityId"] == utility
        assert evidence.json["health"][0]["status"] == "fresh"
    case = read(preview, "/cases/?utilityId=utility-demo-001&source=monitoring&caseId=00000000-0000-0000-0000-000000000064")
    assert case.status_code == 200 and "/static/cases.js" in case.text


def test_preview_empty_error_signed_out_and_utility_denied_keep_actual_read_boundaries(preview):
    path = "/api/utilities/utility-demo-001/monitoring-cases"
    read(preview, "/preview/empty")
    assert read(preview, path).json["cases"] == []
    read(preview, "/preview/error")
    assert read(preview, path).status_code == 503
    read(preview, "/preview/signed-out")
    assert read(preview, "/auth/session").json == {"authenticated": False}
    assert read(preview, path).status_code == 401
    read(preview, "/preview/unauthorized")
    assert read(preview, "/api/utilities/utility-sync/monitoring-cases").status_code == 403
    assert read(preview, path).status_code == 200
    assert read(preview, path + "?windowMinutes=720").status_code == 400
    assert preview.post(path, base_url="http://127.0.0.1:8846",
                        environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 405
    assert preview.get("/", base_url="http://example.invalid:8846",
                       environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 403
