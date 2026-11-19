"""Fakes deterministas para testear el grafo sin red ni LLM real."""

from __future__ import annotations

import hashlib
import re
from typing import Any, TypeVar

from pydantic import BaseModel
from qdrant_client import models

from recruiter_shield.schemas import (
    LLMSignal,
    MessageAssessment,
    RepoAssessment,
    ReportDraft,
    RouteDecision,
    Severity,
)

T = TypeVar("T", bound=BaseModel)


class FakeLLM:
    """Responde según el schema pedido y registra cada llamada."""

    def __init__(self, fail_on: set[str] | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail_on = fail_on or set()

    async def structured(self, schema: type[T], system: str, user: str, *, name: str) -> T:
        self.calls.append((name, user))
        if name in self.fail_on:
            raise RuntimeError(f"fallo simulado en {name}")
        if schema is RouteDecision:
            available = re.search(r"DISPONIBLES: (.+)", user).group(1).split(", ")  # type: ignore[union-attr]
            return RouteDecision(next=available[0], reason="fake: primer disponible")  # type: ignore[return-value]
        if schema is MessageAssessment:
            message = user.split("<<<\n", 1)[1].rsplit("\n>>>", 1)[0]
            first_words = " ".join(message.split()[:4])
            return MessageAssessment(  # type: ignore[return-value]
                signals=[
                    LLMSignal(
                        category="social_engineering",
                        title="Narrativa armada (fake)",
                        evidence=first_words,
                        severity=Severity.LOW,
                        confidence=0.5,
                    ),
                    LLMSignal(
                        category="impersonation",
                        title="Señal inventada",
                        evidence="texto que no existe en el mensaje",
                        severity=Severity.HIGH,
                        confidence=0.9,
                    ),
                ],
                claimed_company=None,
                asks_to_run_code="npm" in message.lower(),
                summary="fake",
            )
        if schema is RepoAssessment:
            return RepoAssessment(likely_malicious="[critical]" in user, explanation="fake")  # type: ignore[return-value]
        if schema is ReportDraft:
            level = re.search(r"Nivel de riesgo: (\w+)", user).group(1)  # type: ignore[union-attr]
            return ReportDraft(
                summary=f"Riesgo {level} (fake)",
                recommendations=["No ejecutes nada"],  # type: ignore[return-value]
                safe_next_steps=["Usá una VM"],
            )
        raise NotImplementedError(schema)


def _tokens(text: str) -> list[str]:
    return re.findall(r"\w{3,}", text.lower())


def _h(token: str, mod: int) -> int:
    return int(hashlib.md5(token.encode()).hexdigest(), 16) % mod


class FakeDense:
    dim = 64

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for t in _tokens(text):
            v[_h(t, self.dim)] += 1.0
        norm = sum(x * x for x in v) ** 0.5 or 1.0
        return [x / norm for x in v]

    async def aembed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    async def aembed_query(self, text: str) -> list[float]:
        return self._vec(text)


class FakeSparse:
    def _vec(self, text: str) -> models.SparseVector:
        counts: dict[int, float] = {}
        for t in _tokens(text):
            idx = _h(t, 100_000)
            counts[idx] = counts.get(idx, 0.0) + 1.0
        return models.SparseVector(indices=list(counts), values=list(counts.values()))

    async def embed_documents(self, texts: list[str]) -> list[models.SparseVector]:
        return [self._vec(t) for t in texts]

    async def embed_query(self, text: str) -> models.SparseVector:
        return self._vec(text)


GOOGLE_DOC_TEXT = (
    "Búsqueda Senior Backend. Proceso: 1) charla por WhatsApp 2) pagar el curso de inducción de 50 USD "
    "3) cloná https://github.com/acme-test/assessment y corré npm install."
)


def rdap_handler(request: Any) -> Any:
    """Transporte httpx simulado: RDAP ('nuevos' vs 'viejos'), Google Docs público/privado y una página web."""
    import httpx

    host, path = request.url.host, request.url.path
    if host == "docs.google.com" and path == "/document/d/PUBLICDOC/export":
        return httpx.Response(200, text=GOOGLE_DOC_TEXT, headers={"content-type": "text/plain; charset=utf-8"})
    if host == "docs.google.com" and path.startswith("/document/d/PRIVATEDOC"):
        return httpx.Response(302, headers={"location": "https://accounts.google.com/ServiceLogin?continue=x"})
    if host == "accounts.google.com":
        return httpx.Response(200, text="<html>Sign in - Google Accounts</html>", headers={"content-type": "text/html"})
    if host == "jobs.example.com":
        html = "<html><script>x=1</script><h1>Backend Engineer</h1><p>Proceso con RR.HH. y CoderPad.</p></html>"
        return httpx.Response(200, text=html, headers={"content-type": "text/html"})
    domain = path.rsplit("/", 1)[-1]
    if "rdap" not in host:
        return httpx.Response(404)
    date = "2026-10-20T00:00:00Z" if any(k in domain for k in ("talent", "jobs", "hr")) else "2004-05-10T00:00:00Z"
    return httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": date}], "entities": []})
