from unittest.mock import patch
from modules.virustotal import VirusTotalClient

def test_mock_mode():
    client = VirusTotalClient(mock=True)
    resp = client.check("any_value", "IP")
    assert "last_analysis_stats" in resp["data"]["attributes"]

@patch("modules.virustotal.requests.get")
def test_real_call_mocked(mock_get):
    # Подготовим имитацию ответа API
    mock_get.return_value.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 70,
                }
            }
        }
    }
    mock_get.return_value.raise_for_status.return_value = None

    client = VirusTotalClient(api_key="FAKE_KEY", mock=False)
    resp = client.check("1.2.3.4", "IP")
    stats = resp["data"]["attributes"]["last_analysis_stats"]
    assert stats["malicious"] == 1
