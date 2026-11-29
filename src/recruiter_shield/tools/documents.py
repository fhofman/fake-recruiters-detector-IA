"""Lectura de documentos de la búsqueda: PDFs subidos y links (Google Docs/Drive/Slides/Sheets, PDFs, páginas web).

- Nunca se ejecuta nada: del PDF se extrae texto y links, y se buscan elementos activos peligrosos
  (JavaScript, acciones de lanzamiento, archivos embebidos).
- Los links de Google se convierten a su URL de exportación pública (texto/PDF). Si el documento no es
  público, Google responde con la página de login y se informa al usuario.
- Protección SSRF: solo http(s), sin IPs privadas/locales, validando cada redirección.
"""

from __future__ import annotations

import asyncio
import io
import ipaddress
import logging
import os
import re
import socket
from html import unescape
from typing import Literal
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel, Field

from recruiter_shield.schemas import DocumentInfo, Finding, Severity

logger = logging.getLogger(__name__)

DocKind = Literal["pdf", "google_doc", "google_slides", "google_sheet", "html", "text"]
URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.I)

_GOOGLE_PATTERNS: tuple[tuple[re.Pattern[str], str, DocKind], ...] = (
    (
        re.compile(r"docs\.google\.com/document/d/([\w-]+)"),
        "https://docs.google.com/document/d/{id}/export?format=txt",
        "google_doc",
    ),
    (
        re.compile(r"docs\.google\.com/presentation/d/([\w-]+)"),
        "https://docs.google.com/presentation/d/{id}/export/txt",
        "google_slides",
    ),
    (
        re.compile(r"docs\.google\.com/spreadsheets/d/([\w-]+)"),
        "https://docs.google.com/spreadsheets/d/{id}/export?format=csv",
        "google_sheet",
    ),
    (re.compile(r"drive\.google\.com/file/d/([\w-]+)"), "https://drive.google.com/uc?export=download&id={id}", "pdf"),
    (
        re.compile(r"drive\.google\.com/(?:open|uc)\?(?:.*&)?id=([\w-]+)"),
        "https://drive.google.com/uc?export=download&id={id}",
        "pdf",
    ),
)

# Elementos activos de PDF: (patrón, título, severidad)
_PDF_ACTIVE = (
    (re.compile(rb"/Launch\b"), "El PDF tiene una acción /Launch (puede intentar abrir programas)", Severity.CRITICAL),
    (re.compile(rb"/(JavaScript|JS)\b"), "El PDF contiene JavaScript embebido", Severity.HIGH),
    (re.compile(rb"/EmbeddedFile\b"), "El PDF trae archivos adjuntos embebidos", Severity.MEDIUM),
    (
        re.compile(rb"/(SubmitForm|RichMedia)\b"),
        "El PDF tiene formularios que envían datos o contenido multimedia activo",
        Severity.MEDIUM,
    ),
)


class DocumentError(RuntimeError):
    pass


class ExtractedDocument(BaseModel):
    name: str
    source: Literal["upload", "url"]
    kind: DocKind
    url: str | None = None
    text: str
    pages: int | None = None
    links: list[str] = Field(default_factory=list)
    active_content: list[str] = Field(default_factory=list, description="Títulos de elementos activos detectados")
    truncated: bool = False

    def info(self) -> DocumentInfo:
        return DocumentInfo(
            name=self.name[:200],
            source=self.source,
            kind=self.kind,
            url=self.url,
            pages=self.pages,
            chars=len(self.text),
            truncated=self.truncated,
            links_found=len(self.links),
        )


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------


def _pdf_active_content(data: bytes) -> list[tuple[str, Severity]]:
    return [(title, sev) for rx, title, sev in _PDF_ACTIVE if rx.search(data)]


def extract_pdf(
    data: bytes,
    name: str,
    source: Literal["upload", "url"],
    max_chars: int,
    url: str | None = None,
    max_pages: int = 50,
) -> ExtractedDocument:
    """Sincrónica (CPU): llamarla con asyncio.to_thread. Lee como máximo `max_pages` páginas (anti-DoS)."""
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    if not data.startswith(b"%PDF"):
        raise DocumentError("El archivo no es un PDF válido")
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                reader.decrypt("")
            except Exception as exc:
                raise DocumentError("El PDF está protegido con contraseña") from exc
        parts: list[str] = []
        links: list[str] = []
        total = 0
        for page in reader.pages[:max_pages]:
            if total > max_chars:
                break
            page_text = page.extract_text() or ""
            total += len(page_text)
            parts.append(page_text)
            for annot in page.get("/Annots") or []:
                obj = annot.get_object()
                action = obj.get("/A")
                uri = action.get_object().get("/URI") if action else None
                if uri:
                    links.append(str(uri))
    except DocumentError:
        raise
    except PdfReadError as exc:
        raise DocumentError(f"No se pudo leer el PDF: {exc}") from exc
    except Exception as exc:  # PDFs malformados pueden romper el parser de muchas formas: nunca un 500
        logger.warning("PDF ilegible (%s): %s", type(exc).__name__, exc)
        raise DocumentError("No se pudo leer el PDF (archivo dañado o con un formato no soportado)") from exc

    text = "\n".join(parts).strip()
    links = list(dict.fromkeys([*links, *(u.rstrip(".,;:") for u in URL_RE.findall(text))]))
    return ExtractedDocument(
        name=name,
        source=source,
        kind="pdf",
        url=url,
        text=text[:max_chars],
        pages=len(reader.pages),
        links=links[:100],
        active_content=[t for t, _ in _pdf_active_content(data)],
        truncated=len(text) > max_chars,
    )


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------


def google_export_url(url: str) -> tuple[str, DocKind] | None:
    for rx, template, kind in _GOOGLE_PATTERNS:
        if m := rx.search(url):
            return template.format(id=m.group(1)), kind
    return None


def html_to_text(html: str) -> str:
    html = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", html)
    html = re.sub(r"(?i)<br\s*/?>|</(p|div|li|h[1-6]|tr)>", "\n", html)
    text = unescape(re.sub(r"<[^>]+>", " ", html))
    return "\n".join(" ".join(line.split()) for line in text.splitlines() if line.strip())


async def assert_public_host(url: str) -> None:
    """Evita SSRF: rechaza esquemas no http(s) y hosts que resuelven a redes privadas/locales."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise DocumentError("Solo se aceptan links http(s)")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(parsed.hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DocumentError(f"No se pudo resolver {parsed.hostname}") from exc
    for info in infos:
        if not is_public_ip(info[4][0]):
            raise DocumentError("El link apunta a una red privada o local")


def _peer_ip(resp: httpx.Response) -> str | None:
    stream = resp.extensions.get("network_stream")
    try:
        addr = stream.get_extra_info("server_addr") if stream is not None else None
    except Exception:
        return None
    return addr[0] if addr else None


def is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _looks_like_google_login(resp: httpx.Response) -> bool:
    host = resp.url.host or ""
    return host.startswith("accounts.google.") or (
        "text/html" in resp.headers.get("content-type", "")
        and "google" in host
        and ("ServiceLogin" in resp.text[:20000] or "accounts.google.com" in resp.text[:20000])
    )


class DocumentFetcher:
    def __init__(
        self, client: httpx.AsyncClient, *, max_bytes: int, max_chars: int, check_host: bool = True, max_pages: int = 50
    ) -> None:
        self._client = client
        self._max_bytes = max_bytes
        self._max_chars = max_chars
        self._check_host = check_host
        # Con un proxy HTTP de salida la IP del socket es la del proxy: ahí solo vale el chequeo previo.
        self._behind_proxy = any(os.environ.get(v) for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"))
        self._max_pages = max_pages

    async def _get(self, url: str) -> httpx.Response:
        """GET con redirecciones manuales (cada salto se valida) y límite de tamaño."""
        for _ in range(6):
            if self._check_host:
                await assert_public_host(url)
            async with self._client.stream("GET", url, follow_redirects=False) as resp:
                # Segunda barrera contra DNS rebinding: la IP a la que realmente se conectó httpx también
                # tiene que ser pública. Se verifica antes de leer el cuerpo, así nada interno se devuelve.
                peer = _peer_ip(resp) if self._check_host else None
                if peer and not self._behind_proxy and not is_public_ip(peer):
                    raise DocumentError("El link apunta a una red privada o local")
                if resp.is_redirect and "location" in resp.headers:
                    url = urljoin(str(resp.url), resp.headers["location"])
                    continue
                if int(resp.headers.get("content-length") or 0) > self._max_bytes:
                    raise DocumentError("El documento es demasiado grande")
                body = bytearray()
                async for chunk in resp.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > self._max_bytes:
                        raise DocumentError("El documento es demasiado grande")
                return httpx.Response(resp.status_code, headers=resp.headers, content=bytes(body), request=resp.request)
        raise DocumentError("Demasiadas redirecciones")

    async def fetch(self, url: str) -> ExtractedDocument:
        export = google_export_url(url)
        target, kind = export if export else (url, None)
        try:
            resp = await self._get(target)
        except httpx.HTTPError as exc:
            raise DocumentError(f"No se pudo descargar el documento: {exc}") from exc

        if _looks_like_google_login(resp) or (export and resp.status_code in (401, 403)):
            raise DocumentError(
                "El documento de Google no es público. Compartilo como 'Cualquier persona con el enlace' o subí el PDF."
            )
        if resp.status_code == 404:
            raise DocumentError("El documento no existe (404)")
        if resp.status_code >= 400:
            raise DocumentError(f"El servidor respondió HTTP {resp.status_code}")

        ctype = resp.headers.get("content-type", "").lower()
        name = urlparse(url).path.rsplit("/", 1)[-1] or urlparse(url).hostname or "documento"
        if resp.content.startswith(b"%PDF") or "application/pdf" in ctype:
            return await asyncio.to_thread(
                extract_pdf, resp.content, name[:200], "url", self._max_chars, url, self._max_pages
            )
        if "text/html" in ctype and kind is None:
            text, doc_kind = html_to_text(resp.text), "html"
        elif ctype.startswith("text/") or kind in ("google_doc", "google_slides", "google_sheet"):
            text, doc_kind = resp.text, kind or "text"
        else:
            raise DocumentError(
                f"Tipo de archivo no soportado ({ctype or 'desconocido'}). Subí un PDF o un link de Google Docs."
            )
        text = text.strip()
        links = list(dict.fromkeys(u.rstrip(".,;:") for u in URL_RE.findall(text)))[:100]
        return ExtractedDocument(
            name=name,
            source="url",
            kind=doc_kind,
            url=url,
            text=text[: self._max_chars],
            links=links,
            truncated=len(text) > self._max_chars,
        )


def active_content_findings(doc: ExtractedDocument) -> list[Finding]:
    severities = {title: sev for _, title, sev in _PDF_ACTIVE}
    return [
        Finding(
            category="document_threat",
            title=title,
            evidence=f"{doc.name}: {title.lower()}",
            severity=severities.get(title, Severity.MEDIUM),
            source="document_analyst",
            confidence=0.8,
            location=doc.name,
        )
        for title in doc.active_content
    ]
