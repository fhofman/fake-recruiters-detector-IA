"""Base de conocimiento sobre Qdrant con búsqueda híbrida (denso + BM25 disperso, fusión RRF).

Todo el acceso a Qdrant es asíncrono (AsyncQdrantClient). Los embeddings densos usan la API
asíncrona del proveedor; los dispersos (BM25 de fastembed) son CPU y corren en un thread.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Protocol

from qdrant_client import AsyncQdrantClient, models

from recruiter_shield.schemas import KBReference

logger = logging.getLogger(__name__)

DENSE = "dense"
SPARSE = "sparse"


class DenseEmbedder(Protocol):
    async def aembed_documents(self, texts: list[str]) -> list[list[float]]: ...
    async def aembed_query(self, text: str) -> list[float]: ...


class SparseEmbedder(Protocol):
    async def embed_documents(self, texts: list[str]) -> list[models.SparseVector]: ...
    async def embed_query(self, text: str) -> models.SparseVector: ...


class FastEmbedSparse:
    """BM25 local vía fastembed (descarga el modelo la primera vez)."""

    def __init__(self, model_name: str) -> None:
        self._model_name = model_name
        self._model: Any = None

    def _load(self) -> Any:
        if self._model is None:
            from fastembed import SparseTextEmbedding

            self._model = SparseTextEmbedding(model_name=self._model_name)
        return self._model

    @staticmethod
    def _to_qdrant(emb: Any) -> models.SparseVector:
        return models.SparseVector(indices=emb.indices.tolist(), values=emb.values.tolist())

    async def embed_documents(self, texts: list[str]) -> list[models.SparseVector]:
        def run() -> list[models.SparseVector]:
            return [self._to_qdrant(e) for e in self._load().embed(texts)]

        return await asyncio.to_thread(run)

    async def embed_query(self, text: str) -> models.SparseVector:
        def run() -> models.SparseVector:
            return self._to_qdrant(next(iter(self._load().query_embed(text))))

        return await asyncio.to_thread(run)


@dataclass
class Chunk:
    id: str
    text: str
    metadata: dict[str, Any]


@dataclass
class RetrievedChunk:
    text: str
    score: float
    metadata: dict[str, Any]

    def reference(self) -> KBReference:
        sources = self.metadata.get("sources") or []
        return KBReference(
            doc_id=self.metadata.get("doc_id", "?"),
            title=self.metadata.get("title", "?"),
            score=round(self.score, 4),
            url=sources[0] if sources else None,
        )


class KnowledgeStore:
    def __init__(
        self, client: AsyncQdrantClient, collection: str, dense: DenseEmbedder, sparse: SparseEmbedder
    ) -> None:
        self._client = client
        self._collection = collection
        self._dense = dense
        self._sparse = sparse

    @property
    def collection(self) -> str:
        return self._collection

    async def ensure_collection(self, dense_dim: int) -> None:
        if await self._client.collection_exists(self._collection):
            return
        await self._client.create_collection(
            self._collection,
            vectors_config={DENSE: models.VectorParams(size=dense_dim, distance=models.Distance.COSINE)},
            sparse_vectors_config={SPARSE: models.SparseVectorParams(modifier=models.Modifier.IDF)},
        )
        for field in ("doc_id", "category", "severity", "content_hash"):
            await self._client.create_payload_index(self._collection, field, models.PayloadSchemaType.KEYWORD)
        logger.info("Colección %s creada (dim=%d)", self._collection, dense_dim)

    async def existing_hashes(self) -> set[str]:
        if not await self._client.collection_exists(self._collection):
            return set()
        hashes: set[str] = set()
        offset = None
        while True:
            points, offset = await self._client.scroll(
                self._collection, limit=256, offset=offset, with_payload=["content_hash"]
            )
            hashes.update(p.payload.get("content_hash", "") for p in points if p.payload)
            if offset is None:
                return hashes

    async def upsert(self, chunks: list[Chunk]) -> int:
        if not chunks:
            return 0
        texts = [c.text for c in chunks]
        dense_vecs, sparse_vecs = await asyncio.gather(
            self._dense.aembed_documents(texts), self._sparse.embed_documents(texts)
        )
        await self.ensure_collection(len(dense_vecs[0]))
        await self._client.upsert(
            self._collection,
            points=[
                models.PointStruct(id=c.id, vector={DENSE: d, SPARSE: s}, payload={**c.metadata, "text": c.text})
                for c, d, s in zip(chunks, dense_vecs, sparse_vecs, strict=True)
            ],
        )
        return len(chunks)

    async def delete_docs_except(self, keep_hashes: set[str]) -> None:
        if not await self._client.collection_exists(self._collection):
            return
        await self._client.delete(
            self._collection,
            points_selector=models.FilterSelector(
                filter=models.Filter(
                    must_not=[models.FieldCondition(key="content_hash", match=models.MatchAny(any=list(keep_hashes)))]
                )
            ),
        )

    async def search(self, query: str, top_k: int = 4, categories: list[str] | None = None) -> list[RetrievedChunk]:
        if not await self._client.collection_exists(self._collection):
            logger.warning("La colección %s no existe todavía", self._collection)
            return []
        dense_q, sparse_q = await asyncio.gather(self._dense.aembed_query(query), self._sparse.embed_query(query))
        flt = (
            models.Filter(must=[models.FieldCondition(key="category", match=models.MatchAny(any=categories))])
            if categories
            else None
        )
        result = await self._client.query_points(
            self._collection,
            prefetch=[
                models.Prefetch(query=dense_q, using=DENSE, limit=top_k * 4, filter=flt),
                models.Prefetch(query=sparse_q, using=SPARSE, limit=top_k * 4, filter=flt),
            ],
            query=models.FusionQuery(fusion=models.Fusion.RRF),
            limit=top_k,
            with_payload=True,
        )
        out = []
        for p in result.points:
            payload = dict(p.payload or {})
            text = payload.pop("text", "")
            out.append(RetrievedChunk(text=text, score=p.score, metadata=payload))
        return out
