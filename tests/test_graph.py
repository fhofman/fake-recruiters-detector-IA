from pathlib import Path

import httpx

from recruiter_shield.agents.nodes import is_grounded
from recruiter_shield.agents.scoring import REPO_UNREADABLE_TITLE, compute_score, repo_evidence
from recruiter_shield.runtime import get_thread, open_runtime, run_turn
from recruiter_shield.schemas import Finding, RiskLevel, Severity
from tests.fakes import FakeLLM, rdap_handler

SAMPLE_PDF = (Path(__file__).resolve().parents[1] / "samples" / "documents" / "busqueda-defi-labs.pdf").read_bytes()

MALICIOUS = {
    "message": "Hi! We're a Web3 startup. Please clone our repo, run npm install and open it in VS Code before tomorrow's call.",
    "sender_email": "defi.labs.hr@gmail.com",
    "claimed_company": "DeFi Labs",
    "repo_url": "local://interview-task-malicious",
    "channel": "linkedin",
}
LEGIT = {
    "message": "Hola Fede, soy recruiter en Acme. Tenemos una búsqueda de backend publicada en "
    "https://boards.greenhouse.io/acme/jobs/123. ¿Te gustaría coordinar una charla la semana que viene?",
    "sender_email": "maria@acme.com",
    "company_website": "https://www.acme.com",
    "claimed_company": "Acme",
}


def test_grounding():
    msg = "Please run npm install and open it in VS Code"
    assert is_grounded("run npm install", msg)
    assert is_grounded("“Please run npm install…open it in VS Code”", msg)
    assert not is_grounded("send me your passport", msg)


def test_scoring_floors():
    exec_req = Finding(
        category="code_execution_request",
        title="a",
        evidence="x",
        severity=Severity.HIGH,
        source="message_analyst",
        confidence=0.5,
    )
    repo = Finding(
        category="repo_install_script",
        title="b",
        evidence="y",
        severity=Severity.HIGH,
        source="repo_inspector",
        confidence=0.5,
    )
    score, level = compute_score([exec_req, repo])
    assert score >= 92 and level == RiskLevel.CRITICAL
    assert compute_score([])[1] == RiskLevel.LOW


def test_repo_evidence_needs_a_critical_or_two_kinds_of_signal():
    def f(category, severity):
        return Finding(category=category, title=category, evidence="x", severity=severity, source="repo_inspector")

    script = f("repo_install_script", Severity.HIGH)
    assert repo_evidence([]) == (False, False)
    assert repo_evidence([f("repo_remote_payload", Severity.MEDIUM)]) == (False, False)
    assert repo_evidence([script, script]) == (True, False)
    assert repo_evidence([script, f("repo_remote_payload", Severity.HIGH)]) == (True, True)
    assert repo_evidence([f("repo_auto_execution", Severity.CRITICAL)]) == (True, True)


async def test_malicious_case_is_critical(runtime):
    res = await run_turn(runtime, "case-malicious", MALICIOUS)
    assert res.verdict.risk_level == RiskLevel.CRITICAL
    assert set(res.verdict.agents_run) == {"message_analyst", "identity_verifier", "repo_inspector", "threat_intel"}
    assert any(r.doc_id == "vscode-tasks-folderopen" for r in res.verdict.references)
    assert any(f.category == "known_campaign" and f.source == "threat_intel" for f in res.findings)
    # la señal inventada por el LLM (evidencia inexistente) se descarta
    assert not any(f.title == "Señal inventada" for f in res.findings)


async def test_legit_case_is_low(runtime):
    res = await run_turn(runtime, "case-legit", LEGIT)
    assert res.verdict.risk_level == RiskLevel.LOW
    assert res.verdict.positive_signals
    assert "repo_inspector" not in res.verdict.agents_run


async def test_follow_up_escalates_and_keeps_memory(runtime):
    first = await run_turn(runtime, "case-followup", {"message": "Hi, we have a senior React role. Interested?"})
    assert first.verdict.risk_level == RiskLevel.LOW
    second = await run_turn(
        runtime,
        "case-followup",
        {
            "message": "Great! Clone https://github.com/x/y, run npm install and open in VS Code ASAP.",
            "repo_url": "local://interview-task-malicious",
        },
    )
    assert second.verdict.risk_level == RiskLevel.CRITICAL
    thread = await get_thread(runtime, "case-followup")
    assert thread.turns == 2 and "Interested?" in thread.case.message


async def test_unreadable_repo_mark_is_cleared_when_later_read(runtime):
    first = await run_turn(runtime, "case-unreadable", {"repo_url": "local://no-existe"})
    assert first.verdict.risk_level == RiskLevel.MEDIUM
    second = await run_turn(runtime, "case-unreadable", {"repo_url": "local://interview-task-clean"})
    assert not any(f.title == REPO_UNREADABLE_TITLE for f in second.verdict.red_flags)


async def test_degrades_gracefully_when_llm_fails(settings, store):
    llm = FakeLLM(fail_on={"supervisor_route", "message_analyst", "repo_inspector", "report_writer"})
    async with open_runtime(settings, llm=llm, store=store, http_transport=httpx.MockTransport(rdap_handler)) as rt:
        res = await run_turn(rt, "case-nollm", MALICIOUS)
    assert res.verdict.risk_level == RiskLevel.CRITICAL
    assert res.verdict.recommendations  # plantilla de respaldo
    assert any("fallback" in s for s in res.steps)


async def test_conversation_survives_restart(settings, store, fake_llm):
    """El checkpointer persistente (SQLite en tests, Postgres en Docker) conserva el caso entre reinicios."""
    transport = httpx.MockTransport(rdap_handler)
    async with open_runtime(settings, llm=fake_llm, store=store, http_transport=transport) as rt:
        await run_turn(rt, "case-restart", MALICIOUS)
    async with open_runtime(settings, llm=fake_llm, store=store, http_transport=transport) as rt2:
        thread = await get_thread(rt2, "case-restart")
        assert thread is not None and thread.verdict.risk_level == RiskLevel.CRITICAL
        res = await run_turn(rt2, "case-restart", {"message": "They also asked for my DNI and CBU."})
        assert (await get_thread(rt2, "case-restart")).turns == 2
        assert any(f.category == "personal_data_request" for f in res.findings)


async def test_rag_hybrid_search(store):
    chunks = await store.search("tarea de VS Code runOn folderOpen que ejecuta una fuente woff2", top_k=3)
    assert chunks[0].metadata["doc_id"] == "vscode-tasks-folderopen"
    filtered = await store.search("pagar curso cripto", top_k=3, categories=["financial_fraud"])
    assert {c.metadata["category"] for c in filtered} == {"financial_fraud"}


async def test_pdf_only_case_detects_repo_and_flags(runtime):
    from recruiter_shield.tools.documents import extract_pdf

    doc = extract_pdf(SAMPLE_PDF, "busqueda-defi-labs.pdf", "upload", 30_000)
    res = await run_turn(runtime, "case-pdf", {"documents": [doc.model_dump(mode="json")]})
    assert res.steps[0].startswith("supervisor → document_analyst")
    assert "message_analyst" not in res.verdict.agents_run  # no había mensaje
    assert "repo_inspector" in res.verdict.agents_run  # el repo salió del PDF
    assert res.verdict.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    cats = {f.category for f in res.findings if f.source == "document_analyst"}
    assert {"code_execution_request", "payment_request", "personal_data_request"} <= cats
    assert res.documents[0].name == "busqueda-defi-labs.pdf" and res.documents[0].links_found == 2


async def test_google_doc_link_case(runtime):
    res = await run_turn(runtime, "case-gdoc", {"document_url": "https://docs.google.com/document/d/PUBLICDOC/edit"})
    assert res.documents[0].kind == "google_doc" and res.documents[0].ok
    assert res.verdict.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    # segundo turno sin documento nuevo: no se vuelve a descargar
    res2 = await run_turn(runtime, "case-gdoc", {"message": "Me escribió de nuevo por WhatsApp"})
    assert "document_analyst" not in res2.verdict.agents_run


async def test_private_google_doc_reports_error(runtime):
    res = await run_turn(
        runtime, "case-private", {"document_url": "https://docs.google.com/document/d/PRIVATEDOC/edit"}
    )
    assert res.documents[0].ok is False and "no es público" in res.documents[0].error
