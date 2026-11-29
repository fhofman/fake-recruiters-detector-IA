"""Ensamblado de dependencias (composition root) y servicio de análisis."""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager, nullcontext
from dataclasses import dataclass
from typing import Any

import httpx
from langgraph.graph.state import CompiledStateGraph
from qdrant_client import AsyncQdrantClient

from recruiter_shield.agents.graph import build_graph
from recruiter_shield.agents.state import Deps
from recruiter_shield.cache import Cache, build_cache
from recruiter_shield.checkpointer import open_checkpointer
from recruiter_shield.config import Settings
from recruiter_shield.llm import StructuredLLM, build_llm
from recruiter_shield.rag.ingest import ingest
from recruiter_shield.rag.store import FastEmbedSparse, KnowledgeStore
from recruiter_shield.schemas import AnalysisResponse, DocumentInfo, Finding, ThreadSummary, Verdict
from recruiter_shield.tools.documents import DocumentFetcher
from recruiter_shield.tools.identity import RdapClient
from recruiter_shield.tools.registry import (
    make_fetch_document_tool,
    make_inspect_repository_tool,
    make_lookup_domain_tool,
    make_search_kb_tool,
)
from recruiter_shield.tools.repo_source import CompositeRepoSource, GitHubRepoSource, LocalRepoSource, RepoSource

logger = logging.getLogger(__name__)


@dataclass
class Runtime:
    settings: Settings
    graph: CompiledStateGraph
    store: KnowledgeStore | None
    cache: Cache
    health: dict[str, str]


def build_repo_source(settings: Settings, client: httpx.AsyncClient, cache: Cache) -> RepoSource:
    github = GitHubRepoSource(
        client,
        cache,
        api_url=settings.github_api_url,
        token=settings.github_token.get_secret_value() if settings.github_token else None,
        max_tree=settings.repo_max_files,
        max_scanned=settings.repo_max_scanned_files,
        max_file_bytes=settings.repo_max_file_bytes,
        cache_ttl_s=settings.cache_ttl_s,
    )
    local = (
        LocalRepoSource(
            settings.local_repos_dir,
            max_scanned=settings.repo_max_scanned_files,
            max_file_bytes=settings.repo_max_file_bytes,
        )
        if settings.allow_local_repos
        else None
    )
    return CompositeRepoSource(github, local)


async def build_store(settings: Settings) -> KnowledgeStore:
    from langchain.embeddings import init_embeddings

    client = AsyncQdrantClient(
        url=settings.qdrant_url,
        api_key=settings.qdrant_api_key.get_secret_value() if settings.qdrant_api_key else None,
    )
    dense = init_embeddings(settings.embeddings_model)
    return KnowledgeStore(client, settings.qdrant_collection, dense, FastEmbedSparse(settings.sparse_model))


async def _open_store_with_retries(settings: Settings, health: dict[str, str]) -> KnowledgeStore | None:
    """Qdrant puede tardar unos segundos en aceptar conexiones al levantar docker compose.

    Si no se logra, el sistema arranca degradado (sin RAG) en lugar de caerse.
    """
    last_exc: Exception | None = None
    for attempt in range(1, settings.startup_retries + 1):
        try:
            kb = await build_store(settings)
            if settings.auto_ingest:
                stats = await ingest(kb, settings.knowledge_base_dir)
                health["knowledge_base"] = f"ok ({stats['total']} chunks, {stats['added']} nuevos)"
            else:
                health["knowledge_base"] = "ok"
            return kb
        except Exception as exc:
            last_exc = exc
            logger.warning("KB no disponible (intento %d/%d): %s", attempt, settings.startup_retries, exc)
            await asyncio.sleep(3)
    health["knowledge_base"] = f"degraded: {last_exc}"
    logger.error("Arranco sin base de conocimiento: %s", last_exc)
    return None


@asynccontextmanager
async def open_runtime(
    settings: Settings,
    *,
    llm: StructuredLLM | None = None,
    store: KnowledgeStore | bool | None = True,
    repo_source: RepoSource | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> AsyncIterator[Runtime]:
    """Abre todos los recursos async y los cierra en orden inverso. Los parámetros permiten inyectar fakes en tests."""
    health: dict[str, str] = {}
    async with AsyncExitStack() as stack:
        client = await stack.enter_async_context(
            httpx.AsyncClient(
                timeout=settings.http_timeout_s,
                transport=http_transport,
                headers={"User-Agent": "recruiter-shield/1.0"},
            )
        )
        cache = await build_cache(settings.redis_url)
        stack.push_async_callback(cache.close)
        health["cache"] = type(cache).__name__

        kb: KnowledgeStore | None
        if store is True:
            kb = await _open_store_with_retries(settings, health)
        else:
            kb = store or None
            health["knowledge_base"] = "injected" if kb else "disabled"

        checkpointer = await stack.enter_async_context(open_checkpointer(settings))
        health["checkpointer"] = settings.checkpointer

        deps = Deps(
            settings=settings,
            llm=llm or build_llm(settings),
            inspect_repository=make_inspect_repository_tool(repo_source or build_repo_source(settings, client, cache)),
            fetch_document=make_fetch_document_tool(
                DocumentFetcher(
                    client,
                    max_bytes=settings.document_max_bytes,
                    max_chars=settings.document_max_chars,
                    check_host=settings.document_block_private_hosts,
                    max_pages=settings.document_max_pdf_pages,
                )
            ),
            lookup_domain=make_lookup_domain_tool(RdapClient(client, cache, settings.rdap_url, settings.cache_ttl_s)),
            search_knowledge_base=make_search_kb_tool(kb),
        )
        yield Runtime(settings=settings, graph=build_graph(deps, checkpointer), store=kb, cache=cache, health=health)


# ---------------------------------------------------------------------------
# Servicio de casos
# ---------------------------------------------------------------------------


def _session_ctx(thread_id: str) -> Any:
    try:
        from openinference.instrumentation import using_session

        return using_session(thread_id)  # agrupa los turnos del caso como "sesión" en Phoenix
    except Exception:
        return nullcontext()


def new_thread_id() -> str:
    """ID de caso de 128 bits: imposible de adivinar, porque quien lo tiene puede leer el caso."""
    return uuid.uuid4().hex


def _config(thread_id: str) -> dict[str, Any]:
    return {
        "configurable": {"thread_id": thread_id},
        "run_name": "recruiter_shield",
        "metadata": {"thread_id": thread_id},
    }


def _to_response(thread_id: str, state: dict[str, Any]) -> AnalysisResponse:
    verdict = Verdict.model_validate(state["verdict"])
    findings = [Finding.model_validate(f) for f in state.get("findings", [])]
    documents = [DocumentInfo.model_validate(d) for d in state.get("documents", [])]
    return AnalysisResponse(
        thread_id=thread_id, verdict=verdict, findings=findings, documents=documents, steps=state.get("steps", [])
    )


async def run_turn(runtime: Runtime, thread_id: str, case_update: dict[str, Any]) -> AnalysisResponse:
    with _session_ctx(thread_id):
        state = await runtime.graph.ainvoke({"case_update": case_update}, config=_config(thread_id))
    return _to_response(thread_id, state)


async def stream_turn(runtime: Runtime, thread_id: str, case_update: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
    """Emite un evento por nodo terminado y, al final, la respuesta completa."""
    with _session_ctx(thread_id):
        async for chunk in runtime.graph.astream(
            {"case_update": case_update}, config=_config(thread_id), stream_mode="updates"
        ):
            for node, update in chunk.items():
                steps = (update or {}).get("steps") or []
                yield {"event": "node", "data": {"node": node, "step": steps[-1] if steps else None}}
    snapshot = await runtime.graph.aget_state(_config(thread_id))
    yield {"event": "result", "data": _to_response(thread_id, snapshot.values).model_dump(mode="json")}


async def get_thread(runtime: Runtime, thread_id: str) -> ThreadSummary | None:
    snapshot = await runtime.graph.aget_state(_config(thread_id))
    values = snapshot.values if snapshot else None
    if not values:
        return None
    return ThreadSummary(
        thread_id=thread_id,
        turns=values.get("turns", 0),
        case=values.get("case"),
        verdict=values.get("verdict"),
        findings=values.get("findings", []),
        documents=values.get("documents", []),
    )
