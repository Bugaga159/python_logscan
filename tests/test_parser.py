import pytest
from modules.log_parser import extract_ip_and_hashes

@pytest.mark.parametrize(
    "text,expected",
    [
        (
            "2025-07-11 12:00:00 INFO User login from 192.168.0.5",
            [("192.168.0.5", "IP")]
        ),
        (
            "Hash: a3b1c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4",
            [("a3b1c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4", "HASH")]
        ),
        (
            "Mixed 10.0.0.1 and hash a3b1c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4",
            [("10.0.0.1", "IP"),
             ("a3b1c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4", "HASH")]
        ),
    ],
)
def test_extract_ip_and_hashes(text, expected):
    result = extract_ip_and_hashes(text)
    assert set(result) == set(expected)
