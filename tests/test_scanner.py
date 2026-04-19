import pytest
import os
from utils import compute_sha256, base64_url_encode, parse_stats

def test_compute_sha256():
    # Создаём файл в текущей папке, а не в Temp
    test_file = "test_temp.txt"
    with open(test_file, "wb") as f:
        f.write(b"test")
    
    sha = compute_sha256(test_file)
    os.remove(test_file)  # удаляем после теста
    
    assert sha == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

def test_base64_url_encode():
    result = base64_url_encode("https://example.com")
    assert result == "aHR0cHM6Ly9leGFtcGxlLmNvbQ"

def test_parse_stats():
    data = {
        'data': {
            'attributes': {
                'last_analysis_stats': {
                    'malicious': 5,
                    'suspicious': 2,
                    'harmless': 100,
                    'undetected': 50
                }
            }
        }
    }
    stats = parse_stats(data)
    assert stats['malicious'] == 5
    assert stats['suspicious'] == 2
    assert stats['harmless'] == 100
    assert stats['undetected'] == 50
    assert stats['total'] == 157
    assert stats['detection_rate'] == "3.2%"