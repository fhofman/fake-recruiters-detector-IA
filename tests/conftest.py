from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from qdrant_client import AsyncQdrantClient

from recruiter_shield.config import Settings
from recruiter_shield.rag.ingest import ingest
from recruiter_shield.rag.store import KnowledgeStore
from recruiter_shield.runtime import Runtime, open_runtime
from tests.fakes import FakeDense, FakeLLM, FakeSparse, rdap_handler

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        environment="test",
        checkpointer="sqlite",
        sqlite_path=str(tmp_path / "ckpt.sqlite"),
        redis_url=None,
        tracing_enabled=False,
        allow_local_repos=True,
        local_repos_dir=ROOT / "samples" / "repos",
        knowledge_base_dir=ROOT / "knowledge_base",
        api_key=None,
        document_block_private_hosts=False,
    )


@pytest_asyncio.fixture
async def store() -> AsyncIterator[KnowledgeStore]:
    client = AsyncQdrantClient(location=":memory:")
    kb = KnowledgeStore(client, "test_kb", FakeDense(), FakeSparse())
    await ingest(kb, ROOT / "knowledge_base")
    yield kb
    await client.close()


@pytest.fixture
def fake_llm() -> FakeLLM:
    return FakeLLM()


@pytest_asyncio.fixture
async def runtime(settings: Settings, store: KnowledgeStore, fake_llm: FakeLLM) -> AsyncIterator[Runtime]:
    async with open_runtime(
        settings, llm=fake_llm, store=store, http_transport=httpx.MockTransport(rdap_handler)
    ) as rt:
        yield rt
