markdown
# VirusTotal Scanner

Анализатор файлов и URL-адресов с использованием VirusTotal API v3.

## Функционал

- ✅ Проверка URL-адресов
- ✅ Проверка локальных файлов (до 32 МБ)
- ✅ Проверка по SHA-256 хешу
- ✅ Автоматическое соблюдение лимитов API (4 запроса/мин)
- ✅ CLI и интерактивный режим
- ✅ Логирование всех проверок
- ✅ Юнит-тесты (pytest)

## Установка

```bash
pip install -r requirements.txt
Настройка
Получите API ключ на https://www.virustotal.com

Создайте файл .env со строкой:

text
VIRUSTOTAL_API_KEY=ваш_ключ
Запуск
bash
# Проверка URL
py main.py --url https://google.com

# Проверка файла
py main.py --file test.txt

# Интерактивный режим
py main.py
Результат проверки google.com
text
Malicious:   0
Suspicious:  0
Harmless:    66
Undetected:  25
Тестирование
bash
pytest tests/test_scanner.py -v