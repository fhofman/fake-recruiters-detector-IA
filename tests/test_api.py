from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from recruiter_shield.api.main import create_app
from recruiter_shield.runtime import open_runtime
from tests.fakes import FakeLLM, rdap_handler

SAMPLE_PDF = (Path(__file__).resolve().parents[1] / "samples" / "documents" / "busqueda-defi-labs.pdf").read_bytes()


@pytest.fixture
def make_client(settings, store):
    @asynccontextmanager
    async def _client(api_key: str | None = None):
        settings.api_key = SecretStr(api_key) if api_key else None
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


async def test_full_flow(make_client):
    async with make_client() as c:
        assert (await c.get("/health")).json()["status"] == "ok"
        r = await c.post(
            "/v1/analyses",
            json={
                "message": "Please clone the repo and run npm install before our call",
                "repo_url": "local://interview-task-malicious",
            },
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"]["risk_level"] == "critical"
        tid = body["thread_id"]

        r2 = await c.post(f"/v1/analyses/{tid}/messages", json={"message": "Also send your DNI"})
        assert r2.status_code == 200
        state = (await c.get(f"/v1/analyses/{tid}")).json()
        assert state["turns"] == 2


async def test_validation_and_not_found(make_client):
    async with make_client() as c:
        assert (await c.post("/v1/analyses", json={"message": ""})).status_code == 422
        bad_repo = await c.post("/v1/analyses", json={"message": "hi", "repo_url": "http://evil.example/x"})
        assert bad_repo.status_code == 422
        extra = await c.post("/v1/analyses", json={"message": "hi", "unexpected": 1})
        assert extra.status_code == 422
        assert (await c.get("/v1/analyses/doesnotexist")).status_code == 404
        assert (await c.post("/v1/analyses/doesnotexist/messages", json={"message": "x"})).status_code == 404


async def test_api_key(make_client):
    async with make_client(api_key="s3cret") as c:
        assert (await c.post("/v1/analyses", json={"message": "hola"})).status_code == 401
        ok = await c.post("/v1/analyses", json={"message": "hola"}, headers={"X-API-Key": "s3cret"})
        assert ok.status_code == 200


async def test_stream(make_client):
    async with (
        make_client() as c,
        c.stream("POST", "/v1/analyses/stream", json={"message": "Join our Telegram and run npm install"}) as r,
    ):
        text = "".join([chunk async for chunk in r.aiter_text()])
    assert "event: thread" in text and "event: node" in text and "event: result" in text
    assert "supervisor" in text


async def test_upload_pdf_without_other_fields(make_client):
    pdf = SAMPLE_PDF
    async with make_client() as c:
        r = await c.post(
            "/v1/analyses/upload",
            files={"file": ("busqueda.pdf", pdf, "application/pdf")},
            data={"message": "", "sender_email": ""},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["documents"][0]["name"] == "busqueda.pdf"
        assert body["verdict"]["risk_level"] in ("high", "critical")

        # continuar el mismo caso con un mensaje, sin archivo
        r2 = await c.post("/v1/analyses/upload", data={"thread_id": body["thread_id"], "message": "Me pidió el CBU"})
        assert r2.status_code == 200
        assert (await c.get(f"/v1/analyses/{body['thread_id']}")).json()["turns"] == 2


async def test_upload_requires_something(make_client):
    async with make_client() as c:
        assert (await c.post("/v1/analyses/upload", data={"message": ""})).status_code == 422
        bad = await c.post("/v1/analyses/upload", files={"file": ("x.pdf", b"no soy pdf", "application/pdf")})
        assert bad.status_code == 422


async def test_only_link_is_enough(make_client):
    async with make_client() as c:
        r = await c.post("/v1/analyses", json={"document_url": "https://docs.google.com/document/d/PUBLICDOC/edit"})
        assert r.status_code == 200, r.text
        assert r.json()["documents"][0]["kind"] == "google_doc"


async def test_swagger_placeholders_are_ignored(make_client):
    payload = {
        "message": "Hi, I came across your background in blockchain. I'm connecting with engineers for a CEX "
        "development project at AlphaNex. I'd be glad to connect and briefly discuss the opportunity.",
        "sender_name": "daniel garcia bolivar",
        "sender_email": "string",
        "claimed_company": "alphanex",
        "company_website": "https://www.alpha-nex.de/",
        "profile_url": "https://www.linkedin.com/in/daniel-garcia-bolivar-2861ab210/",
        "repo_url": "string",
        "channel": "linkedin",
        "thread_id": "string",
    }
    async with make_client() as c:
        r = await c.post("/v1/analyses", json=payload)
        assert r.status_code == 200, r.text
        case = (await c.get(f"/v1/analyses/{r.json()['thread_id']}")).json()["case"]
        assert case["sender_email"] is None and case["repo_url"] is None
        # un email mal escrito de verdad sigue siendo un error
        bad = await c.post("/v1/analyses", json={"message": "hola", "sender_email": "daniel@"})
        assert bad.status_code == 422


async def test_web_ui_is_served(make_client):
    async with make_client(api_key="secreta") as c:
        root = await c.get("/")
        assert root.status_code in (302, 307) and root.headers["location"] == "/ui/"
        page = await c.get("/ui/")
        assert page.status_code == 200 and "Recruiter Shield" in page.text
        assert 'id="btn-privacy"' in page.text and 'id="dlg-privacy"' in page.text
        assert (await c.get("/ui/app.js")).status_code == 200
        assert (await c.get("/ui/styles.css")).status_code == 200
