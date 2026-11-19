FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    FASTEMBED_CACHE_PATH=/app/.cache/fastembed

WORKDIR /app

# Dependencias primero para aprovechar la caché de capas
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --upgrade pip && pip install ".[anthropic]"

COPY knowledge_base ./knowledge_base
COPY samples ./samples
COPY scripts ./scripts
COPY tests ./tests

RUN useradd --create-home --uid 1000 app && mkdir -p /app/.cache /app/data && chown -R app:app /app
USER app

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/health').status==200 else 1)"

CMD ["uvicorn", "recruiter_shield.api.main:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000"]
