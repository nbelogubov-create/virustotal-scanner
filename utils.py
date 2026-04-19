import hashlib
import base64

def compute_sha256(file_path: str) -> str:
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def base64_url_encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().strip('=')

def parse_stats(data: dict) -> dict:
    stats = data['data']['attributes']['last_analysis_stats']
    total = sum(stats.values())
    return {
        'malicious': stats.get('malicious', 0),
        'suspicious': stats.get('suspicious', 0),
        'harmless': stats.get('harmless', 0),
        'undetected': stats.get('undetected', 0),
        'total': total,
        'detection_rate': f"{(stats.get('malicious', 0) / total * 100):.1f}%" if total else "0%"
    }