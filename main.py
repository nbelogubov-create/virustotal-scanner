import requests
import time
import base64
import argparse
import os
import hashlib

API_KEY = "a843e3916b0a3915726a123a9395cfc84c8646744058a12424c25af0b600dd90"
BASE_URL = "https://www.virustotal.com/api/v3"

def compute_sha256(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def scan_url(url):
    print(f"\n[*] Проверка URL: {url}")
    encoded = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": API_KEY}
    
    resp = requests.get(f"{BASE_URL}/urls/{encoded}", headers=headers)
    
    if resp.status_code == 404:
        print("[*] URL не найден, отправляем на анализ...")
        resp = requests.post(f"{BASE_URL}/urls", headers=headers, json={"url": url})
        if resp.status_code != 200:
            print(f"[!] Ошибка: {resp.status_code}")
            return
        analysis_id = resp.json()["data"]["id"]
        print("[*] Ждем 30 секунд...")
        time.sleep(30)
        resp = requests.get(f"{BASE_URL}/analyses/{analysis_id}", headers=headers)
    
    if resp.status_code != 200:
        print(f"[!] Ошибка: {resp.status_code}")
        return
    
    data = resp.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    
    print(f"\n{'='*50}")
    print("РЕЗУЛЬТАТ ПРОВЕРКИ URL")
    print(f"{'='*50}")
    print(f"Malicious:   {stats.get('malicious', 0)}")
    print(f"Suspicious:  {stats.get('suspicious', 0)}")
    print(f"Harmless:    {stats.get('harmless', 0)}")
    print(f"Undetected:  {stats.get('undetected', 0)}")
    print(f"{'='*50}\n")

def scan_file(file_path):
    if not os.path.exists(file_path):
        print(f"Файл не найден: {file_path}")
        return
    
    print(f"\n[*] Проверка файла: {file_path}")
    file_hash = compute_sha256(file_path)
    print(f"[*] SHA-256: {file_hash}")
    
    headers = {"x-apikey": API_KEY}
    resp = requests.get(f"{BASE_URL}/files/{file_hash}", headers=headers)
    
    if resp.status_code == 404:
        print("[*] Файл не найден, загружаем...")
        if os.path.getsize(file_path) > 32 * 1024 * 1024:
            print("Файл больше 32 МБ")
            return
        with open(file_path, 'rb') as f:
            files = {'file': f}
            resp = requests.post(f"{BASE_URL}/files", headers=headers, files=files)
        if resp.status_code != 200:
            print(f"Ошибка загрузки: {resp.status_code}")
            return
        analysis_id = resp.json()["data"]["id"]
        print("[*] Ждем 30 секунд...")
        time.sleep(30)
        resp = requests.get(f"{BASE_URL}/analyses/{analysis_id}", headers=headers)
    
    if resp.status_code != 200:
        print(f"Ошибка: {resp.status_code}")
        return
    
    data = resp.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    
    print(f"\n{'='*50}")
    print("РЕЗУЛЬТАТ ПРОВЕРКИ ФАЙЛА")
    print(f"{'='*50}")
    print(f"Malicious:   {stats.get('malicious', 0)}")
    print(f"Suspicious:  {stats.get('suspicious', 0)}")
    print(f"Harmless:    {stats.get('harmless', 0)}")
    print(f"Undetected:  {stats.get('undetected', 0)}")
    print(f"{'='*50}\n")

def scan_by_hash(file_hash):
    print(f"\n[*] Проверка хеша: {file_hash}")
    headers = {"x-apikey": API_KEY}
    resp = requests.get(f"{BASE_URL}/files/{file_hash}", headers=headers)
    
    if resp.status_code == 404:
        print("Отчёт не найден")
        return
    
    if resp.status_code != 200:
        print(f"Ошибка: {resp.status_code}")
        return
    
    data = resp.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    
    print(f"\n{'='*50}")
    print("РЕЗУЛЬТАТ ПРОВЕРКИ ПО ХЕШУ")
    print(f"{'='*50}")
    print(f"Malicious:   {stats.get('malicious', 0)}")
    print(f"Suspicious:  {stats.get('suspicious', 0)}")
    print(f"Harmless:    {stats.get('harmless', 0)}")
    print(f"Undetected:  {stats.get('undetected', 0)}")
    print(f"{'='*50}\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", help="URL для проверки")
    parser.add_argument("--file", help="Путь к файлу")
    parser.add_argument("--hash", help="SHA-256 хеш")
    args = parser.parse_args()
    
    if args.url:
        scan_url(args.url)
    elif args.file:
        scan_file(args.file)
    elif args.hash:
        scan_by_hash(args.hash)
    else:
        print("Используйте:")
        print("  py main.py --url https://google.com")
        print("  py main.py --file test.txt")
        print("  py main.py --hash SHA256")
