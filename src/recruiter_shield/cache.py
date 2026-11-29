"""Caché asíncrona sobre Redis, con fallback en memoria si Redis no está configurado o no responde."""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Protocol

from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)


class Cache(Protocol):
    async def get_json(self, key: str) -> Any | None: ...
    async def set_json(self, key: str, value: Any, ttl_s: int) -> None: ...
    async def incr(self, key: str, ttl_s: int) -> int: ...
    async def close(self) -> None: ...


class MemoryCache:
    def __init__(self) -> None:
        self._data: dict[str, tuple[float, str]] = {}

    async def get_json(self, key: str) -> Any | None:
        item = self._data.get(key)
        if not item:
            return None
        expires, raw = item
        if expires < time.monotonic():
            self._data.pop(key, None)
            return None
        return json.loads(raw)

    async def set_json(self, key: str, value: Any, ttl_s: int) -> None:
        self._data[key] = (time.monotonic() + ttl_s, json.dumps(value))

    async def incr(self, key: str, ttl_s: int) -> int:
        """Contador con vencimiento (para rate limiting)."""
        current = await self.get_json(key) or 0
        expires = self._data.get(key, (time.monotonic() + ttl_s, ""))[0]
        self._data[key] = (expires, json.dumps(current + 1))
        return current + 1

    async def close(self) -> None:
        self._data.clear()


class RedisCache:
    """Errores de Redis nunca rompen un análisis: se loguean y se sigue sin caché."""

    def __init__(self, url: str, prefix: str = "rshield:") -> None:
        self._redis = Redis.from_url(url, decode_responses=True)
        self._prefix = prefix

    async def ping(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except RedisError:
            return False

    async def get_json(self, key: str) -> Any | None:
        try:
            raw = await self._redis.get(self._prefix + key)
        except RedisError as exc:
            logger.warning("Redis GET falló: %s", exc)
            return None
        return json.loads(raw) if raw else None

    async def set_json(self, key: str, value: Any, ttl_s: int) -> None:
        try:
            await self._redis.set(self._prefix + key, json.dumps(value), ex=ttl_s)
        except RedisError as exc:
            logger.warning("Redis SET falló: %s", exc)

    async def incr(self, key: str, ttl_s: int) -> int:
        """INCR + EXPIRE en una transacción. Si Redis falla, no bloquea (devuelve 0)."""
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.incr(self._prefix + key)
                pipe.expire(self._prefix + key, ttl_s, nx=True)
                count, _ = await pipe.execute()
            return int(count)
        except RedisError as exc:
            logger.warning("Redis INCR falló: %s", exc)
            return 0

    async def close(self) -> None:
        await self._redis.aclose()


async def build_cache(redis_url: str | None) -> Cache:
    if not redis_url:
        return MemoryCache()
    cache = RedisCache(redis_url)
    if await cache.ping():
        logger.info("Caché Redis conectada")
        return cache
    logger.warning("Redis no disponible en %s; uso caché en memoria", redis_url)
    await cache.close()
    return MemoryCache()
