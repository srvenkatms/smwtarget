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


def test_preview_alerts_use_actual_authorized_aggregate_and_native_normalizers_for_each_window(preview):
    path = "/cyber-review/api/utilities/utility-demo-001/security-alerts"
    for hours, expected in [(24, 3), (168, 4), (720, 4)]:
        result = read(preview, path + f"?windowHours={hours}")
        assert result.status_code == 200 and result.json["total"] == expected
        assert result.json["crossSourceDuplicatesRemoved"] == 1
    read(preview, "/preview/empty")
    assert read(preview, path + "?windowHours=24").json["total"] == 0
    read(preview, "/preview/partial")
    result = read(preview, path + "?windowHours=24").json
    assert result["total"] is None and result["sources"][1]["status"] == "unauthorized"
    assert result["sources"][0]["count"] == 2
    read(preview, "/preview/error")
    assert {item["status"] for item in read(preview, path + "?windowHours=24").json["sources"]} == {"unavailable"}
    read(preview, "/preview/not-configured")
    assert {item["status"] for item in read(preview, path + "?windowHours=24").json["sources"]} == {"not-configured"}
    read(preview, "/preview/security-denied")
    assert read(preview, path + "?windowHours=24").status_code == 403
    assert read(preview, "/api/utilities/utility-demo-001/monitoring-cases").status_code == 200
    read(preview, "/preview/signed-out")
    assert read(preview, path + "?windowHours=24").status_code == 401
