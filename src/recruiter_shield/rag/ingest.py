"""Ingesta idempotente de la base de conocimiento (markdown con frontmatter YAML).

Cada sección `#`/`##` es un chunk con los metadatos del documento. Se usa un hash del contenido
para no re-embeber chunks que no cambiaron y borrar los que ya no existen.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import uuid
from pathlib import Path

import yaml

from recruiter_shield.rag.store import Chunk, KnowledgeStore

logger = logging.getLogger(__name__)
_FRONTMATTER = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)
_NS = uuid.UUID("8a4c9c38-3a0e-4c55-9d2c-3b7d9f2c1e11")


def parse_document(path: Path) -> list[Chunk]:
    raw = path.read_text(encoding="utf-8")
    m = _FRONTMATTER.match(raw)
    if not m:
        raise ValueError(f"{path.name}: falta frontmatter YAML")
    meta = yaml.safe_load(m.group(1)) or {}
    body = m.group(2)
    doc_id = meta.get("id") or path.stem
    sections = re.split(r"(?m)^(?=#{1,2} )", body)
    chunks: list[Chunk] = []
    for idx, section in enumerate(s.strip() for s in sections):
        if not section:
            continue
        heading = section.splitlines()[0].lstrip("# ").strip()
        text = f"{meta.get('title', doc_id)} — {heading}\n\n{section}"
        content_hash = hashlib.sha256(text.encode()).hexdigest()[:24]
        chunks.append(
            Chunk(
                id=str(uuid.uuid5(_NS, f"{doc_id}:{idx}:{content_hash}")),
                text=text,
                metadata={
                    "doc_id": doc_id,
                    "title": meta.get("title", doc_id),
                    "section": heading,
                    "category": meta.get("category", "general"),
                    "tactics": meta.get("tactics", []),
                    "severity": meta.get("severity", "info"),
                    "sources": meta.get("sources", []),
                    "content_hash": content_hash,
                },
            )
        )
    return chunks


async def load_chunks(kb_dir: Path) -> list[Chunk]:
    def run() -> list[Chunk]:
        files = sorted(kb_dir.glob("*.md"))
        if not files:
            raise FileNotFoundError(f"No hay documentos .md en {kb_dir}")
        return [c for f in files for c in parse_document(f)]

    return await asyncio.to_thread(run)


async def ingest(store: KnowledgeStore, kb_dir: Path) -> dict[str, int]:
    chunks = await load_chunks(kb_dir)
    existing = await store.existing_hashes()
    new = [c for c in chunks if c.metadata["content_hash"] not in existing]
    added = await store.upsert(new)
    await store.delete_docs_except({c.metadata["content_hash"] for c in chunks})
    logger.info("Ingesta KB: %d chunks totales, %d nuevos", len(chunks), added)
    return {"total": len(chunks), "added": added}
