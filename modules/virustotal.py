import requests
from typing import Dict, Any

class VirusTotalClient:
    def __init__(self, api_key: str = None, mock: bool = False):
        self.api_key = api_key
        self.mock = mock
        self.headers = {"x-apikey": api_key} if api_key else {}

    def _mock_response(self, value: str, typ: str) -> Dict[str, Any]:
        return {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 1,
                        "undetected": 70
                    },
                    "last_analysis_results": {}
                }
            }
        }

    def check(self, value: str, typ: str) -> Dict[str, Any]:
        if self.mock or not self.api_key:
            return self._mock_response(value, typ)

        if typ == "IP":
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        else:  # HASH
            url = f"https://www.virustotal.com/api/v3/files/{value}"

        resp = requests.get(url, headers=self.headers, timeout=10)
        resp.raise_for_status()
        return resp.json()
