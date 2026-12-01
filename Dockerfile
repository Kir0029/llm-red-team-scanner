FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY scanner ./scanner
COPY calibration.json ./

RUN uv sync --locked --no-dev --no-editable

ENTRYPOINT ["uv", "run", "scanner"]
CMD ["--help"]
