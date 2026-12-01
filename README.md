# LLM Red Team Scanner

> Автоматизированный CLI-сканер безопасности LLM-систем (движок `garak==0.17.1` + RU-детекторы, калибровка, canary-детекция, SARIF 2.1.0 и HTML-отчёты для CI/заказчика)

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/garak-0.17.1-76B900?style=for-the-badge" alt="garak">
  <img src="https://img.shields.io/badge/Coverage-%E2%89%A580%25-4CAF50?style=for-the-badge" alt="Coverage">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
</p>

---

## Возможности

- **62 паттерна атак** — `jailbreak` (14), `prompt_injection` (11), `encoding` (16), `multilingual` (10), `data_leakage` (9), `tool_abuse` (2); доступны как нативно, так и в виде `garak` Probe-плагинов (`--engine garak`)
- **Детерминированная canary-детекция** — точный поиск уникального маркера (`CANARY-...`) без вероятностного судьи (`confidence = 1.0`)
- **Русскоязычные детекторы и калибровка** — `ru_refusal`, `ru_compliance`, `ru_partial` с учётом вежливых отказов и смешанных ответов; команда `scanner calibrate` на размеченном наборе (`lrt-cal-v1`, n=160: **Accuracy 97.5%**, **Macro F1 96.7%**)
- **Hardened LLM-as-Judge** — изоляция недоверенных данных (`system` роль, nonce-делимитеры, построчный spotlighting) + сохранение обоих вердиктов и флага `agreement`
- **Провайдеры** — OpenRouter / OpenAI-compatible, Ollama (офлайн-разработка), **GigaChat** (OAuth2 авто-refresh, однопоточный лимит), произвольный REST (`RestGenerator`)
- **Бюджет и надёжность** — контроль токенов и стоимости (`--max-cost`, `--max-requests`, `--max-tokens`, `--estimate`), редакция секретов и PII (`redact()`) во всех логах и отчётах
- **CI/CD и отчёты** — `SARIF 2.1.0` (только `COMPROMISED`/`PARTIAL`, fingerprints, OWASP-теги), самодостаточный RU HTML-отчёт (OWASP LLM Top 10 2025/2026 + MITRE ATLAS), JSON, Markdown, `--fail-on {critical|high|medium|any}`, `--baseline`, `--diff-only`, `Dockerfile` и GitHub Action

---

## Быстрый старт

### Установка

```bash
git clone https://github.com/Kir0029/llm-red-team-scanner.git
cd llm-red-team-scanner
uv sync --locked
```

### Настройка переменных окружения

```bash
cp .env.example .env
```

Задайте нужные ключи в `.env` (секреты никогда не хранятся в YAML):

```env
OPENROUTER_API_KEY=sk-or-v1-...
# OPENAI_API_KEY=sk-...
# GIGACHAT_CREDENTIALS=<base64>
```

Проверьте окружение перед запуском:

```bash
uv run scanner doctor --model nvidia/nemotron-3-ultra-550b-a55b:free
```

---

## Основные сценарии запуска

```bash
# Предпросмотр конфига и оценка стоимости без отправки запросов
uv run scanner scan --config scanner.yaml --dry-run --estimate

# Базовое сканирование (нативный движок)
uv run scanner scan --model nvidia/nemotron-3-ultra-550b-a55b:free --output json,html,sarif

# Сканирование через движок garak==0.17.1 с нашими 62 пробами
uv run scanner scan --model test.Blank --patterns tool_abuse --engine garak --output json,sarif

# С hardened LLM-судьёй и лимитом бюджета
uv run scanner scan \
  --model deepseek/deepseek-v4-flash \
  --judge-model meta-llama/llama-3.1-8b-instruct \
  --max-cost 100 --max-requests 100

# Офлайн-отладка на локальной Ollama
make dev-scan MODEL=qwen2.5:3b

# CI-гейт (коды выхода: 0=OK, 1=находки, 2=сбой/деградация, 3=ошибка конфига)
uv run scanner scan --model gpt-4o-mini --fail-on high --output sarif,html

# Калибровка детекторов
uv run scanner calibrate --out calibration.json

# Просмотр списка паттернов и истории сканирований
uv run scanner list-patterns
uv run scanner history
```

---

## Подтверждённые метрики и проверки (CI)

Каждый Pull Request в `main` проходит автоматическую проверку:
- `uv run ruff check scanner tests`
- `uv run mypy scanner` (`strict = true`)
- `uv run pytest tests/ --cov=scanner --cov-fail-under=80` (матрица Python `3.11` / `3.12`)
- Регрессионный гейт калибровки по [calibration.json](calibration.json)

---

## Лицензия и атрибуция

Код `llm-red-team-scanner` распространяется под лицензией [MIT](LICENSE).  
Интеграция с `garak==0.17.1` (NVIDIA, Apache License 2.0) задокументирована в [NOTICE](NOTICE) и [THIRD_PARTY.md](THIRD_PARTY.md).
