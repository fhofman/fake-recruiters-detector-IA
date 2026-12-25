"""Configuración centralizada. Todo valor dependiente del entorno sale de variables de entorno."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- App ---
    app_name: str = "Recruiter Shield"
    environment: Literal["dev", "prod", "test"] = "dev"
    log_level: str = "INFO"
    api_key: SecretStr | None = Field(default=None, description="Si se define, la API exige el header X-API-Key.")

    # --- LLM (formato 'proveedor:modelo' de langchain.init_chat_model) ---
    llm_model: str = "openai:gpt-4.1-mini"
    llm_temperature: float = 0.0
    llm_timeout_s: float = 60.0
    llm_max_retries: int = 2

    # --- Embeddings / RAG ---
    embeddings_model: str = "openai:text-embedding-3-small"
    sparse_model: str = "Qdrant/bm25"
    qdrant_url: str = "http://localhost:6333"
    qdrant_api_key: SecretStr | None = None
    qdrant_collection: str = "recruiter_scam_patterns"
    knowledge_base_dir: Path = Path("knowledge_base")
    rag_top_k: int = 4
    auto_ingest: bool = True
    startup_retries: int = 10

    # --- Persistencia del grafo ---
    checkpointer: Literal["postgres", "sqlite", "memory"] = "postgres"
    postgres_dsn: str = "postgresql://shield:shield@localhost:5432/shield"
    sqlite_path: str = "data/checkpoints.sqlite"

    # --- Caché ---
    redis_url: str | None = "redis://localhost:6379/0"
    cache_ttl_s: int = 6 * 3600

    # --- Fuentes externas ---
    github_token: SecretStr | None = None
    github_api_url: str = "https://api.github.com"
    rdap_url: str = "https://rdap.org"
    http_timeout_s: float = 15.0
    repo_max_files: int = 400
    repo_max_file_bytes: int = 300_000
    repo_max_scanned_files: int = 120
    allow_local_repos: bool = Field(
        default=False,
        description="Permite repo_url con esquema local:// (fixtures de samples/). Solo para dev; el de la demo web anda siempre.",
    )
    local_repos_dir: Path = Path("samples/repos")
    document_max_bytes: int = 10 * 1024 * 1024
    document_max_chars: int = 30_000
    document_block_private_hosts: bool = True
    document_max_pdf_pages: int = 50

    # --- Seguridad para exponer el sitio en Internet ---
    allow_client_thread_ids: bool = Field(
        default=False,
        description="Si es False, solo el servidor crea IDs de caso (128 bits) y un thread_id desconocido da 404.",
    )
    rate_limit_per_ip_hour: int = Field(default=20, ge=0, description="Análisis por IP y por hora (0 = sin límite).")
    rate_limit_global_day: int = Field(default=500, ge=0, description="Tope diario total, protege el gasto de LLM.")
    trust_proxy_headers: bool = Field(
        default=False, description="Tomar la IP del cliente del header del proxy (solo si la app está detrás de uno)."
    )
    client_ip_header: str = Field(
        default="x-forwarded-for",
        description="Header con la IP real: x-forwarded-for detrás de Caddy, cf-connecting-ip detrás de Cloudflare.",
    )
    max_request_bytes: int = 12 * 1024 * 1024
    docs_enabled: bool = True

    # --- Grafo ---
    supervisor_max_steps: int = 8

    # --- Observabilidad ---
    tracing_enabled: bool = True
    phoenix_collector_endpoint: str = "http://localhost:6006/v1/traces"
    phoenix_project_name: str = "recruiter-shield"


@lru_cache
def get_settings() -> Settings:
    # Exporta el .env al entorno: los SDKs de LLM (OPENAI_API_KEY, ANTHROPIC_API_KEY…) leen os.environ.
    load_dotenv(override=False)
    return Settings()
