.PHONY: test lint typecheck calibrate dev-scan

test:
	uv run pytest tests/ --cov=scanner --cov-report=term-missing

lint:
	uv run ruff check scanner tests

typecheck:
	uv run mypy scanner

calibrate:
	uv run scanner calibrate --out calibration.json

# Offline local Ollama dev scan (no external network required)
dev-scan:
	uv run scanner scan --model $(or $(MODEL),qwen2.5:3b) --patterns tool_abuse --output console,json --output-dir ./reports
