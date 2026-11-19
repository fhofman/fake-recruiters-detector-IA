import io
from pathlib import Path

import httpx
import pytest
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DictionaryObject, NameObject, TextStringObject

from recruiter_shield.tools.documents import (
    DocumentError,
    DocumentFetcher,
    active_content_findings,
    assert_public_host,
    extract_pdf,
    google_export_url,
    html_to_text,
)
from tests.fakes import rdap_handler

DOCS = Path(__file__).resolve().parents[1] / "samples" / "documents"


def test_extract_pdf_text_and_links():
    doc = extract_pdf((DOCS / "busqueda-defi-labs.pdf").read_bytes(), "busqueda.pdf", "upload", 30_000)
    assert doc.pages == 1 and "Proceso de selección" in doc.text
    assert "https://github.com/defi-labs-hr-example/marketplace-assessment" in doc.links
    assert "https://defilabs-careers.example/jobs/42" in doc.links  # link de anotación
    assert doc.active_content == []


def test_pdf_with_javascript_is_flagged():
    src = PdfReader(DOCS / "busqueda-acme-backend.pdf")
    writer = PdfWriter()
    writer.append(src)
    writer._root_object[NameObject("/OpenAction")] = DictionaryObject(
        {NameObject("/S"): NameObject("/JavaScript"), NameObject("/JS"): TextStringObject("app.alert('test');")}
    )
    buf = io.BytesIO()
    writer.write(buf)
    doc = extract_pdf(buf.getvalue(), "js.pdf", "upload", 30_000)
    findings = active_content_findings(doc)
    assert any("JavaScript" in f.title for f in findings)


def test_rejects_non_pdf():
    with pytest.raises(DocumentError):
        extract_pdf(b"hola", "x.pdf", "upload", 100)


def test_google_export_urls():
    assert google_export_url("https://docs.google.com/document/d/AbC_1-2/edit?usp=sharing") == (
        "https://docs.google.com/document/d/AbC_1-2/export?format=txt",
        "google_doc",
    )
    assert google_export_url("https://drive.google.com/file/d/XYZ/view")[1] == "pdf"
    assert google_export_url("https://docs.google.com/presentation/d/P1/edit")[1] == "google_slides"
    assert google_export_url("https://example.com/job") is None


def test_html_to_text():
    assert html_to_text("<script>evil()</script><h1>Hola</h1><p>mundo &amp; más</p>") == "Hola\nmundo & más"


async def test_private_hosts_blocked():
    with pytest.raises(DocumentError):
        await assert_public_host("http://127.0.0.1:8000/admin")
    with pytest.raises(DocumentError):
        await assert_public_host("file:///etc/passwd")


async def test_fetcher_google_public_private_and_html():
    async with httpx.AsyncClient(transport=httpx.MockTransport(rdap_handler)) as client:
        f = DocumentFetcher(client, max_bytes=1_000_000, max_chars=10_000, check_host=False)
        doc = await f.fetch("https://docs.google.com/document/d/PUBLICDOC/edit")
        assert doc.kind == "google_doc" and "npm install" in doc.text
        assert "https://github.com/acme-test/assessment" in doc.links
        with pytest.raises(DocumentError, match="no es público"):
            await f.fetch("https://docs.google.com/document/d/PRIVATEDOC/edit")
        page = await f.fetch("https://jobs.example.com/backend")
        assert page.kind == "html" and "CoderPad" in page.text and "x=1" not in page.text


async def test_fetcher_size_limit():
    async with httpx.AsyncClient(transport=httpx.MockTransport(rdap_handler)) as client:
        f = DocumentFetcher(client, max_bytes=10, max_chars=10_000, check_host=False)
        with pytest.raises(DocumentError, match="grande"):
            await f.fetch("https://docs.google.com/document/d/PUBLICDOC/edit")
