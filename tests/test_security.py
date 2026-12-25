"""Protecciones para publicar el sitio: rate limiting, IDs de caso, headers, tamaños y SSRF."""

import asyncio
import io
import socket
import threading
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from pypdf import PdfReader, PdfWriter
from starlette.requests import Request

from recruiter_shield.api.main import create_app
from recruiter_shield.runtime import open_runtime
from recruiter_shield.security import client_ip
from recruiter_shield.tools import documents
from recruiter_shield.tools.documents import DocumentError, DocumentFetcher, extract_pdf, is_public_ip
from tests.fakes import FakeLLM, rdap_handler

DOCS = Path(__file__).resolve().parents[1] / "samples" / "documents"


@pytest.fixture
def client_for(settings, store):
    @asynccontextmanager
    async def _client(**overrides):
        for k, v in overrides.items():
            setattr(settings, k, v)
        app = create_app(
            settings,
            runtime_factory=lambda: open_runtime(
                settings, llm=FakeLLM(), store=store, http_transport=httpx.MockTransport(rdap_handler)
            ),
        )
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
        ):
            yield c

    return _client


async def test_rate_limit_per_ip(client_for):
    async with client_for(rate_limit_per_ip_hour=2, rate_limit_global_day=0) as c:
        for _ in range(2):
            assert (await c.post("/v1/analyses", json={"message": "hola"})).status_code == 200
        blocked = await c.post("/v1/analyses", json={"message": "hola"})
        assert blocked.status_code == 429 and "Retry-After" in blocked.headers
        # leer un caso o la salud no consume cupo
        assert (await c.get("/health")).status_code == 200


async def test_global_daily_cap(client_for):
    async with client_for(rate_limit_per_ip_hour=0, rate_limit_global_day=1) as c:
        assert (await c.post("/v1/analyses", json={"message": "hola"})).status_code == 200
        assert (await c.post("/v1/analyses", json={"message": "hola"})).status_code == 429


async def test_client_cannot_create_thread_ids(client_for):
    async with client_for(allow_client_thread_ids=False) as c:
        r = await c.post("/v1/analyses", json={"message": "hola", "thread_id": "abcdef"})
        assert r.status_code == 404
        ok = await c.post("/v1/analyses", json={"message": "hola"})
        tid = ok.json()["thread_id"]
        assert len(tid) == 32  # 128 bits
        # continuar un caso existente sí se puede
        assert (await c.post("/v1/analyses", json={"message": "otra cosa", "thread_id": tid})).status_code == 200
        up = await c.post("/v1/analyses/upload", data={"message": "hola", "thread_id": "zzzzzz"})
        assert up.status_code == 404


async def test_security_headers_and_csp(client_for):
    async with client_for() as c:
        ui = await c.get("/ui/")
        assert "frame-ancestors 'none'" in ui.headers["content-security-policy"]
        assert ui.headers["x-content-type-options"] == "nosniff"
        api = await c.get("/health")
        assert api.headers["x-frame-options"] == "DENY" and "content-security-policy" not in api.headers


async def test_request_too_large(client_for):
    async with client_for(max_request_bytes=1000) as c:
        r = await c.post("/v1/analyses", content=b"x" * 2000, headers={"content-type": "application/json"})
        assert r.status_code == 413


async def test_prod_hides_docs_and_error_details(client_for):
    async with client_for(docs_enabled=False, environment="prod") as c:
        assert (await c.get("/docs")).status_code == 404
        assert (await c.get("/openapi.json")).status_code == 404
        comps = (await c.get("/health")).json()["components"]
        assert all(":" not in v for v in comps.values())


async def test_prod_only_reads_demo_fixture(client_for):
    async with client_for(allow_local_repos=False, environment="prod") as c:
        demo = (await c.post("/v1/analyses", json={"repo_url": "local://interview-task-malicious"})).json()
        assert demo["verdict"]["risk_level"] == "critical"

        # el resto sigue bloqueado, y un repo que no se pudo leer nunca se informa como riesgo bajo
        other = (await c.post("/v1/analyses", json={"repo_url": "local://interview-task-clean"})).json()
        assert "deshabilitados" in str(other)
        assert other["verdict"]["risk_level"] == "medium"


def _request(headers: dict[str, str], host: str = "10.0.0.5") -> Request:
    scope = {"type": "http", "headers": [(k.encode(), v.encode()) for k, v in headers.items()], "client": (host, 1)}
    return Request(scope)


def test_client_ip_only_trusts_proxy_when_configured():
    req = _request({"x-forwarded-for": "203.0.113.9, 10.0.0.1", "cf-connecting-ip": "198.51.100.7"})
    assert client_ip(req, trust_proxy=False) == "10.0.0.5"  # sin proxy, el header se puede falsificar
    assert client_ip(req, trust_proxy=True) == "203.0.113.9"  # solo el header configurado
    assert client_ip(req, trust_proxy=True, header="cf-connecting-ip") == "198.51.100.7"
    assert client_ip(_request({"x-forwarded-for": "basura"}), trust_proxy=True) == "10.0.0.5"


def test_pdf_page_cap_and_broken_pdf():
    src = PdfReader(DOCS / "busqueda-acme-backend.pdf")
    writer = PdfWriter()
    for _ in range(5):
        writer.append(src)
    buf = io.BytesIO()
    writer.write(buf)
    doc = extract_pdf(buf.getvalue(), "x.pdf", "upload", 30_000, max_pages=2)
    assert doc.pages == 5 and doc.text.count("Responsabilidades") == 2
    with pytest.raises(DocumentError):
        extract_pdf(b"%PDF-1.7\n garbage \x00\x01", "roto.pdf", "upload", 1000)


def test_public_ip_rules():
    assert is_public_ip("8.8.8.8")
    for ip in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0", "fd00::1"):
        assert not is_public_ip(ip), ip


async def test_peer_ip_check_blocks_dns_rebinding(monkeypatch):
    """Aunque el chequeo previo de DNS 'diga' que es pública, si el socket terminó en una IP interna se corta."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.end_headers()
            self.wfile.write(b"secreto interno")

        def log_message(self, *args):
            pass

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    async def fake_check(url):  # simula un DNS que devolvió una IP pública en el chequeo previo
        return None

    monkeypatch.setattr(documents, "assert_public_host", fake_check)
    try:
        async with httpx.AsyncClient(trust_env=False) as client:
            fetcher = DocumentFetcher(client, max_bytes=10_000, max_chars=1000, check_host=True)
            fetcher._behind_proxy = False
            with pytest.raises(DocumentError, match="red privada"):
                await fetcher.fetch(f"http://127.0.0.1:{port}/")
    finally:
        server.shutdown()
        await asyncio.sleep(0)
