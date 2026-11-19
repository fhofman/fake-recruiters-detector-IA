"""Checkpointer de LangGraph: Postgres en producción, SQLite o memoria para desarrollo/tests."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver

from recruiter_shield.config import Settings

logger = logging.getLogger(__name__)


@asynccontextmanager
async def open_checkpointer(settings: Settings) -> AsyncIterator[BaseCheckpointSaver]:
    if settings.checkpointer == "postgres":
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
        from psycopg.rows import dict_row
        from psycopg_pool import AsyncConnectionPool

        async with AsyncConnectionPool(
            settings.postgres_dsn,
            min_size=1,
            max_size=10,
            kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
            open=False,
        ) as pool:
            await pool.open(wait=True, timeout=30)
            saver = AsyncPostgresSaver(pool)  # type: ignore[arg-type]
            await saver.setup()  # crea/migra las tablas de checkpoints (idempotente)
            logger.info("Checkpointer Postgres listo")
            yield saver
    elif settings.checkpointer == "sqlite":
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        Path(settings.sqlite_path).parent.mkdir(parents=True, exist_ok=True)
        async with AsyncSqliteSaver.from_conn_string(settings.sqlite_path) as saver:
            logger.info("Checkpointer SQLite en %s", settings.sqlite_path)
            yield saver
    else:
        logger.warning("Checkpointer en memoria: las conversaciones se pierden al reiniciar")
        yield InMemorySaver()
