"""Logging estructurado y trazas OpenTelemetry hacia Arize Phoenix (instrumentación OpenInference)."""

from __future__ import annotations

import logging
import sys

from recruiter_shield.config import Settings

logger = logging.getLogger(__name__)
_instrumented = False


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        stream=sys.stdout,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def setup_tracing(settings: Settings) -> bool:
    """Registra el TracerProvider de Phoenix e instrumenta LangChain/LangGraph.

    Cada request genera una traza con spans para: el grafo, cada nodo (Supervisor y agentes),
    cada llamada al LLM (prompt, respuesta, tokens), cada tool (input/output) y los retrievers.
    """
    global _instrumented
    if not settings.tracing_enabled or _instrumented:
        return _instrumented
    try:
        from openinference.instrumentation.langchain import LangChainInstrumentor
        from phoenix.otel import register

        provider = register(
            endpoint=settings.phoenix_collector_endpoint,
            project_name=settings.phoenix_project_name,
            batch=True,
            verbose=False,
        )
        LangChainInstrumentor().instrument(tracer_provider=provider)
        _instrumented = True
        logger.info(
            "Tracing habilitado → %s (proyecto %s)", settings.phoenix_collector_endpoint, settings.phoenix_project_name
        )
    except Exception as exc:
        logger.warning("No se pudo inicializar el tracing: %s", exc)
    return _instrumented


def current_trace_id() -> str | None:
    """ID de la traza activa (para devolverlo en la respuesta y buscarlo en Phoenix)."""
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        return format(ctx.trace_id, "032x") if ctx.is_valid else None
    except Exception:
        return None
