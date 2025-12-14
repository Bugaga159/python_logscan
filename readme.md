# LogScan – утилита для анализа логов и проверки угроз через VirusTotal

Проект демонстрирует, как собрать подозрительные артефакты (IP‑адреса, SHA‑256‑хэши) из лог‑файлов, проверить их через API VirusTotal (или мок‑режим) и сформировать отчёт в CSV/JSON.  
В дополнение реализованы:

* Набор автоматических тестов 

---

## Содержание

1. [Структура проекта](#структура-проекта)  
2. [Требования](#требования)  
3. [Установка и запуск (venv)](#установка-и-запуск-venv)  
4. [Запуск CLI‑утилиты](#запуск-cli-утилиты)
5. [Тесты](#тесты)  
6. [Git‑ignore](#gitignore)  

---

## Структура проекта


```
logscan/
│
├── main.py                 # основной скрипт
├── requirements.txt
├── README.md
│
├── modules/
│   ├── log_parser.py
│   ├── virustotal.py
│   └── report_generator.py
│
├── tests/
│   ├── test_parser.py
│   ├── test_virustotal.py
│   ├── test_report.py
│
├── logs/                   # пример лог‑файлов
│   └── sample.log
│
└── output/                 # сгенерированные отчёты
    └── report.csv
```

---

## Требования

* Python 3.9 или новее  
* `pip` (для установки зависимостей)  

Внешних сервисов требуется только **API‑key VirusTotal** (можно работать в мок‑режиме без ключа).

---

## Установка и запуск (venv)

1. **Создаём виртуальное окружение**  

   ```bash
   # в корне проекта
   python -m venv venv          # создаёт папку venv
   ```

2. **Активируем окружение**  

   *Linux / macOS*  

   ```bash
   source venv/bin/activate
   ```

   *Windows*  

   ```cmd
   venv\Scripts\activate
   ```

3. **Устанавливаем зависимости**  

   ```bash
   pip install -r requirements.txt
   ```

4. **(Опционально) Проверяем, что всё работает**  

   ```bash
   python -m unittest discover -s tests
   ```

---

## Запуск CLI‑утилиты

```bash
python main.py \
    -log-file logs/sample.log \
    -api-key YOUR_VT_API_KEY \   # можно опустить → будет использовать mock
    -output output \
    -format csv                 # или json
```

Параметр `-mock` принудительно включает мок‑режим:

```bash
python main.py -log-file logs/sample.log -mock -output output -format json
```

---

## Тесты

```bash
pytest
```

### Чтобы увидеть покрытие кода:

```bash
pytest --cov=modules
```

Тесты покрывают:

* Парсер логов (`extract_ip_and_hashes`)  
* Клиент VirusTotal (реальный запрос – мок‑подмена)  
* Генерацию отчётов CSV/JSON
