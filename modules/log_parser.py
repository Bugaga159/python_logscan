import re
from typing import List, Tuple

IP_REGEX = re.compile(
    r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
)
SHA256_REGEX = re.compile(
    r'\b[a-fA-F0-9]{64}\b'
)

def extract_ip_and_hashes(text: str) -> List[Tuple[str, str]]:
    results = []
    for ip in IP_REGEX.findall(text):
        results.append((ip, "IP"))
    for h in SHA256_REGEX.findall(text):
        results.append((h, "HASH"))
    return results
