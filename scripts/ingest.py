"""Re-ingesta manual de la base de conocimiento (la API ya lo hace al arrancar si AUTO_INGEST=true)."""

from __future__ import annotations

import asyncio

from recruiter_shield.config import get_settings
from recruiter_shield.observability import setup_logging
from recruiter_shield.rag.ingest import ingest
from recruiter_shield.runtime import build_store


async def main() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    store = await build_store(settings)
    print(await ingest(store, settings.knowledge_base_dir))


if __name__ == "__main__":
    asyncio.run(main())
