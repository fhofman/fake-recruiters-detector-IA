"""Tools de los agentes como StructuredTool de LangChain con args_schema Pydantic.

Usar StructuredTool (en lugar de llamar funciones sueltas) da dos cosas:
1. Validación de entrada con Pydantic antes de ejecutar (ValidationError si el input es inválido).
2. Cada invocación aparece como span de tipo TOOL en Phoenix, con input y output.
"""

from __future__ import annotations

from typing import Any

from langchain_core.tools import StructuredTool

from recruiter_shield.rag.store import KnowledgeStore
from recruiter_shield.schemas import DocumentFetchInput, DomainLookupInput, KnowledgeSearchInput, RepoFetchInput
from recruiter_shield.tools.documents import DocumentError, DocumentFetcher
from recruiter_shield.tools.identity import RdapClient
from recruiter_shield.tools.repo_scanner import scan_repository
from recruiter_shield.tools.repo_source import RepoFetchError, RepoSource


def make_inspect_repository_tool(source: RepoSource) -> StructuredTool:
    async def inspect_repository(repo_url: str) -> dict[str, Any]:
        try:
            snapshot = await source.fetch(repo_url)
        except RepoFetchError as exc:
            return {"ok": False, "error": str(exc)}
        findings = scan_repository(snapshot)
        key_files = {
            p: c[:1500]
            for p, c in snapshot.files.items()
            if p.endswith(("package.json", ".vscode/tasks.json")) or p.startswith(".devcontainer/")
        }
        return {
            "ok": True,
            "meta": snapshot.meta.model_dump(mode="json"),
            "total_files": len(snapshot.paths),
            "scanned_files": len(snapshot.files),
            "truncated": snapshot.truncated,
            "paths_sample": snapshot.paths[:80],
            "key_files": key_files,
            "findings": [f.model_dump(mode="json") for f in findings],
        }

    return StructuredTool.from_function(
        coroutine=inspect_repository,
        name="inspect_repository",
        description="Descarga (sin ejecutar) un repositorio y corre el análisis estático de seguridad.",
        args_schema=RepoFetchInput,
    )


def make_fetch_document_tool(fetcher: DocumentFetcher) -> StructuredTool:
    async def fetch_document(url: str) -> dict[str, Any]:
        try:
            doc = await fetcher.fetch(url)
        except DocumentError as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "document": doc.model_dump(mode="json")}

    return StructuredTool.from_function(
        coroutine=fetch_document,
        name="fetch_document",
        description="Descarga y extrae el texto de un documento público (Google Docs/Drive/Slides, PDF o web).",
        args_schema=DocumentFetchInput,
    )


def make_lookup_domain_tool(rdap: RdapClient) -> StructuredTool:
    async def lookup_domain(domain: str) -> dict[str, Any]:
        info = await rdap.lookup(domain)
        return info.model_dump(mode="json")

    return StructuredTool.from_function(
        coroutine=lookup_domain,
        name="lookup_domain",
        description="Consulta RDAP: fecha de registro y registrar de un dominio.",
        args_schema=DomainLookupInput,
    )


def make_search_kb_tool(store: KnowledgeStore | None) -> StructuredTool:
    async def search_knowledge_base(query: str, top_k: int = 4, categories: list[str] | None = None) -> list[dict]:
        if store is None:
            return []
        chunks = await store.search(query, top_k=top_k, categories=categories)
        return [{"text": c.text, "score": c.score, "metadata": c.metadata} for c in chunks]

    return StructuredTool.from_function(
        coroutine=search_knowledge_base,
        name="search_knowledge_base",
        description="Búsqueda híbrida en la base de patrones de estafas de reclutamiento.",
        args_schema=KnowledgeSearchInput,
    )
