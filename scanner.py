import time
import os
import requests
from exceptions import APIKeyError, QuotaExceededError, FileTooLargeError, AnalysisTimeoutError, NetworkError
from logger_config import setup_logger
from utils import compute_sha256, base64_url_encode, parse_stats

logger = setup_logger()

BASE_URL = 'https://www.virustotal.com/api/v3'
MAX_FILE_SIZE = 32 * 1024 * 1024
REQUEST_DELAY = 15

class VirusTotalScanner:
    def __init__(self, api_key: str):
        if not api_key:
            raise APIKeyError("API ключ не найден")
        self.api_key = api_key
        self.headers = {'x-apikey': api_key}
        self.last_request = 0

    def _wait_for_rate_limit(self):
        elapsed = time.time() - self.last_request
        if elapsed < REQUEST_DELAY:
            time.sleep(REQUEST_DELAY - elapsed)
        self.last_request = time.time()

    def _request(self, method: str, url: str, **kwargs):
        self._wait_for_rate_limit()
        try:
            resp = requests.request(method, url, headers=self.headers, **kwargs)
            if resp.status_code == 429:
                raise QuotaExceededError("Превышен лимит: 4 запроса в минуту")
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.ConnectionError:
            raise NetworkError("Нет подключения к интернету")
        except requests.exceptions.RequestException as e:
            logger.error(f"Ошибка: {e}")
            raise

    def get_file_report(self, file_hash: str):
        url = f"{BASE_URL}/files/{file_hash}"
        return self._request('GET', url)

    def upload_file(self, file_path: str) -> str:
        if os.path.getsize(file_path) > MAX_FILE_SIZE:
            raise FileTooLargeError(f"Файл больше 32 МБ")

        url = f"{BASE_URL}/files"
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            self._wait_for_rate_limit()
            resp = requests.post(url, headers={'x-apikey': self.api_key}, files=files)
            if resp.status_code == 429:
                raise QuotaExceededError("Превышен лимит запросов")
            resp.raise_for_status()
            return resp.json()['data']['id']

    def get_analysis_result(self, analysis_id: str) -> dict:
        url = f"{BASE_URL}/analyses/{analysis_id}"
        for _ in range(8):
            time.sleep(15)
            result = self._request('GET', url)
            if result and result['data']['attributes']['status'] == 'completed':
                return result
        raise AnalysisTimeoutError("Анализ не завершился за 2 минуты")

    def scan_file(self, file_path: str) -> dict:
        logger.info(f"Проверка файла: {file_path}")
        file_hash = compute_sha256(file_path)
        report = self.get_file_report(file_hash)
        if report:
            return parse_stats(report)
        analysis_id = self.upload_file(file_path)
        result = self.get_analysis_result(analysis_id)
        return parse_stats(result)

    def scan_url(self, url: str) -> dict:
        logger.info(f"Проверка URL: {url}")
        encoded = base64_url_encode(url)
        report = self._request('GET', f"{BASE_URL}/urls/{encoded}")
        if report:
            return parse_stats(report)
        resp = self._request('POST', f"{BASE_URL}/urls", json={'url': url})
        if not resp:
            raise Exception("Не удалось отправить URL")
        result = self.get_analysis_result(resp['data']['id'])
        return parse_stats(result)

    def scan_by_hash(self, file_hash: str):
        report = self.get_file_report(file_hash)
        return parse_stats(report) if report else None