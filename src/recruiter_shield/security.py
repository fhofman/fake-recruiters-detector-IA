"""Protecciones para exponer la API y la interfaz web en Internet.

- Rate limiting por IP y tope diario global: cada análisis cuesta llamadas al LLM, así que sin límite
  cualquiera puede agotar el saldo de la API key (abuso de costo / denegación de servicio).
- Límite de tamaño del cuerpo de la request (antes de que FastAPI lea el multipart).
- Headers de seguridad (CSP en la interfaz web, anti-clickjacking, nosniff, referrer).
"""

from __future__ import annotations

import ipaddress
import logging
import time
from collections.abc import Awaitable, Callable

from fastapi import HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from recruiter_shield.cache import Cache
from recruiter_shield.config import Settings

logger = logging.getLogger(__name__)

# La UI carga fuentes de Google Fonts; todo lo demás sale del propio dominio.
UI_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "  # la UI usa estilos inline numéricos
    "font-src https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
COMMON_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def client_ip(request: Request, trust_proxy: bool, header: str = "x-forwarded-for") -> str:
    """IP del cliente.

    El header del proxy solo se acepta si la app está detrás de uno, y solo el header que ese proxy
    controla (Caddy reescribe X-Forwarded-For; aceptar cualquier otro permitiría falsificar la IP
    y esquivar el rate limiting).
    """
    if trust_proxy and (value := request.headers.get(header)):
        candidate = value.split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    return request.client.host if request.client else "unknown"


class RateLimiter:
    def __init__(self, cache: Cache, settings: Settings) -> None:
        self._cache = cache
        self._settings = settings

    async def check(self, request: Request) -> None:
        s = self._settings
        now = int(time.time())
        if s.rate_limit_per_ip_hour:
            ip = client_ip(request, s.trust_proxy_headers, s.client_ip_header)
            count = await self._cache.incr(f"rl:ip:{ip}:{now // 3600}", 3600)
            if count > s.rate_limit_per_ip_hour:
                logger.warning("Rate limit por IP superado: %s", ip)
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    f"Llegaste al límite de {s.rate_limit_per_ip_hour} análisis por hora. Probá más tarde.",
                    headers={"Retry-After": str(3600 - now % 3600)},
                )
        if s.rate_limit_global_day:
            count = await self._cache.incr(f"rl:global:{now // 86400}", 86400)
            if count > s.rate_limit_global_day:
                logger.error("Tope diario global de análisis alcanzado (%d)", s.rate_limit_global_day)
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    "El servicio alcanzó su límite diario de análisis. Volvé a intentar mañana.",
                    headers={"Retry-After": str(86400 - now % 86400)},
                )


def make_security_middleware(
    settings: Settings,
) -> Callable[[Request, Callable[[Request], Awaitable[Response]]], Awaitable[Response]]:
    async def middleware(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > settings.max_request_bytes:
            return JSONResponse({"detail": "La solicitud es demasiado grande"}, status_code=413)
        response = await call_next(request)
        for key, value in COMMON_HEADERS.items():
            response.headers.setdefault(key, value)
        if request.url.path.startswith("/ui"):
            response.headers.setdefault("Content-Security-Policy", UI_CSP)
        return response

    return middleware
