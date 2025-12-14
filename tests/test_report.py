import pytest
from modules.report_generator import build_report

@pytest.fixture
def findings():
    return [
        {
            "value": "192.168.0.1",
            "type": "IP",
            "result": {"malicious": 0, "suspicious": 0,
                       "harmless": 1, "undetected": 70},
            "date": "2025-07-11 12:00:00"
        }
    ]

def test_csv_output(tmp_path, findings):
    out_file = tmp_path / "report.csv"
    build_report(findings, fmt="csv", out_path=str(out_file))
    assert out_file.exists()
    content = out_file.read_text()
    assert "192.168.0.1" in content
    assert "IP" in content

def test_json_output(tmp_path, findings):
    out_file = tmp_path / "report.json"
    build_report(findings, fmt="json", out_path=str(out_file))
    assert out_file.exists()

    import json
    data = json.loads(out_file.read_text())
    assert data[0]["value"] == "192.168.0.1"
