"""Nodos del grafo: intake, Supervisor, cuatro especialistas y redactor del veredicto."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.types import Command
from pydantic import ValidationError

from recruiter_shield.agents import prompts
from recruiter_shield.agents.reporting import fallback_report
from recruiter_shield.agents.scoring import REPO_CATEGORIES, REPO_UNREADABLE_TITLE, compute_score, dedupe, rank
from recruiter_shield.agents.state import AgentState, Deps
from recruiter_shield.schemas import (
    WORKERS,
    CaseInput,
    DocumentInfo,
    Finding,
    KBReference,
    MessageAssessment,
    RepoAssessment,
    ReportDraft,
    RouteDecision,
    Severity,
    Verdict,
)
from recruiter_shield.tools.documents import ExtractedDocument, active_content_findings
from recruiter_shield.tools.identity import DomainInfo, domain_age_findings, static_identity_checks
from recruiter_shield.tools.text_signals import analyze_text

logger = logging.getLogger(__name__)

CAMPAIGN_DOCS = {"contagious-interview", "vscode-tasks-folderopen", "npm-lifecycle-scripts", "obfuscation-indicators"}


def _norm(text: str) -> str:
    text = text.lower().replace("…", " ").replace("...", " ")
    text = re.sub(r"[\"'“”‘’«»`]", "", text)
    return " ".join(text.split())


def is_grounded(evidence: str, source: str) -> bool:
    """La evidencia que cita el LLM tiene que existir en el texto original (anti-alucinación)."""
    ev = _norm(evidence)
    if len(ev) < 4:
        return False
    src = _norm(source)
    if ev in src:
        return True
    # Permite citas recortadas con "…": todas las partes deben estar en el texto
    parts = [p for p in (_norm(x) for x in re.split(r"…|\.\.\.", evidence)) if len(p) >= 4]
    return bool(parts) and all(p in src for p in parts)


def _findings(state: AgentState) -> list[Finding]:
    out = []
    for raw in state.get("findings", []):
        try:
            out.append(Finding.model_validate(raw))
        except ValidationError:
            logger.warning("Hallazgo inválido descartado: %s", raw)
    return out


def _dump(findings: list[Finding]) -> list[dict[str, Any]]:
    return [f.model_dump(mode="json") for f in findings]


def _case_brief(case: dict[str, Any]) -> str:
    fields = ["sender_name", "sender_email", "claimed_company", "company_website", "profile_url", "repo_url", "channel"]
    return "\n".join(f"- {k}: {case[k]}" for k in fields if case.get(k)) or "- (sin datos adicionales)"


def _done(state: AgentState, name: str, note: str) -> dict[str, Any]:
    return {"completed": [*state.get("completed", []), name], "steps": [*state.get("steps", []), f"{name}: {note}"]}


class Nodes:
    def __init__(self, deps: Deps) -> None:
        self.d = deps

    # ------------------------------------------------------------------ intake
    async def intake(self, state: AgentState) -> dict[str, Any]:
        update = {k: v for k, v in (state.get("case_update") or {}).items() if v is not None}
        new_message: str = (update.pop("message", "") or "").strip()
        uploads: list[dict[str, Any]] = update.pop("documents", [])
        case = {**(state.get("case") or {}), **update}
        previous = case.get("message")
        if new_message:
            case["message"] = f"{previous}\n---\n{new_message}" if previous else new_message

        analyzed = list(state.get("analyzed_urls", []))
        doc_url = update.get("document_url")
        pending_urls = [doc_url] if doc_url and doc_url not in analyzed else []

        ext = analyze_text(new_message)
        prev = state.get("extracted") or {}
        extracted = {
            "urls": list(dict.fromkeys([*prev.get("urls", []), *ext.urls])),
            "emails": list(dict.fromkeys([*prev.get("emails", []), *ext.emails])),
            "github_repos": list(dict.fromkeys([*prev.get("github_repos", []), *ext.github_repos])),
        }
        if ext.github_repos and not update.get("repo_url"):
            case["repo_url"] = ext.github_repos[0]
        if not case.get("sender_email") and ext.emails:
            case["sender_email"] = ext.emails[0]
        case = CaseInput.model_validate(case).model_dump(mode="json")  # valida lo extraído

        attachments = [d.get("name", "documento") for d in uploads] + pending_urls
        note = f"[adjuntos: {', '.join(attachments)}]" if attachments else ""
        return {
            "case": case,
            "case_update": {},
            "current_message": new_message,
            "pending_documents": uploads,
            "pending_urls": pending_urls,
            "extracted": extracted,
            "completed": [],
            "steps": [],
            "supervisor_steps": 0,
            "turns": state.get("turns", 0) + 1,
            "messages": [HumanMessage(content=" ".join(x for x in (new_message, note) if x) or "(sin texto)")],
        }

    # -------------------------------------------------------------- supervisor
    def _available(self, state: AgentState) -> list[str]:
        case = state.get("case") or {}
        completed = set(state.get("completed", []))
        non_repo_urls = [u for u in (state.get("extracted") or {}).get("urls", []) if "github.com" not in u]
        applicable = {
            "document_analyst": bool(state.get("pending_documents") or state.get("pending_urls")),
            "message_analyst": bool(state.get("current_message")),
            "identity_verifier": bool(
                case.get("sender_email") or case.get("company_website") or non_repo_urls or case.get("profile_url")
            ),
            "repo_inspector": bool(case.get("repo_url")),
            "threat_intel": bool(completed),
        }
        return [w for w in WORKERS if applicable[w] and w not in completed]

    async def supervisor(self, state: AgentState) -> Command:
        n = state.get("supervisor_steps", 0)
        available = self._available(state)
        completed = state.get("completed", [])

        if n >= self.d.settings.supervisor_max_steps or not available:
            goto, reason = "report_writer", "no quedan agentes aplicables o se alcanzó el límite de pasos"
        elif "document_analyst" in available:
            goto, reason = "document_analyst", "primero se leen los documentos: pueden traer links, emails o el repo"
        elif "message_analyst" in available and not completed:
            goto, reason = "message_analyst", "el caso empieza por el análisis del mensaje"
        else:
            goto, reason = await self._route_with_llm(state, available)
            # Guardrail: nunca cerrar el caso con un repositorio sin inspeccionar
            if goto == "report_writer" and "repo_inspector" in available:
                goto, reason = "repo_inspector", "guardrail: hay un repositorio sin inspeccionar"

        return Command(
            goto=goto,
            update={"supervisor_steps": n + 1, "steps": [*state.get("steps", []), f"supervisor → {goto}: {reason}"]},
        )

    async def _route_with_llm(self, state: AgentState, available: list[str]) -> tuple[str, str]:
        findings = rank(dedupe(_findings(state)))
        summary = "\n".join(f"- [{f.severity}] {f.title} ({f.source})" for f in findings[:12]) or "- ninguno"
        user = (
            f"Datos del caso:\n{_case_brief(state.get('case') or {})}\n\n"
            f"Agentes ejecutados en este turno: {', '.join(state.get('completed', [])) or 'ninguno'}\n"
            f"Hallazgos hasta ahora:\n{summary}\n\n"
            f"DISPONIBLES: {', '.join([*available, 'report_writer'])}"
        )
        try:
            decision = await self.d.llm.structured(RouteDecision, prompts.SUPERVISOR, user, name="supervisor_route")
        except Exception as exc:
            logger.warning("Supervisor LLM falló (%s); uso orden por defecto", exc)
            return available[0], "fallback determinista (LLM no disponible)"
        if decision.next != "report_writer" and decision.next not in available:
            return available[0], f"fallback: el LLM eligió '{decision.next}', no disponible"
        return decision.next, decision.reason

    # -------------------------------------------------------- document_analyst
    async def document_analyst(self, state: AgentState) -> dict[str, Any]:
        case = dict(state.get("case") or {})
        docs: list[ExtractedDocument] = [
            ExtractedDocument.model_validate(d) for d in state.get("pending_documents", [])
        ]
        infos: list[DocumentInfo] = []
        findings: list[Finding] = []
        analyzed = list(state.get("analyzed_urls", []))

        for url in state.get("pending_urls", []):
            analyzed.append(url)
            result = await self.d.fetch_document.ainvoke({"url": url})
            if result.get("ok"):
                docs.append(ExtractedDocument.model_validate(result["document"]))
            else:
                infos.append(
                    DocumentInfo(
                        name=url[:200],
                        source="url",
                        kind="desconocido",
                        url=url,
                        ok=False,
                        error=str(result.get("error"))[:300],
                    )
                )
                findings.append(
                    Finding(
                        category="document_threat",
                        title="No se pudo leer el documento compartido",
                        evidence=str(result.get("error"))[:400],
                        severity=Severity.INFO,
                        source="document_analyst",
                        confidence=0.5,
                        location=url[:300],
                    )
                )

        prev = state.get("extracted") or {}
        extracted = {k: list(prev.get(k, [])) for k in ("urls", "emails", "github_repos")}
        contexts: list[str] = []
        kept = dropped = 0
        for doc in docs:
            infos.append(doc.info())
            findings += active_content_findings(doc)
            ext = analyze_text(doc.text + "\n" + "\n".join(doc.links))
            findings += [
                f.model_copy(update={"source": "document_analyst", "location": doc.name[:300]}) for f in ext.findings
            ]
            extracted["urls"] = list(dict.fromkeys([*extracted["urls"], *ext.urls, *doc.links]))
            extracted["emails"] = list(dict.fromkeys([*extracted["emails"], *ext.emails]))
            extracted["github_repos"] = list(dict.fromkeys([*extracted["github_repos"], *ext.github_repos]))
            if ext.github_repos and not case.get("repo_url"):
                case["repo_url"] = ext.github_repos[0]
            if ext.emails and not case.get("sender_email"):
                case["sender_email"] = ext.emails[0]
            contexts.append(f"### {doc.name} ({doc.kind})\n{doc.text[:3000]}")

            if not doc.text.strip():
                continue
            det_categories = {f.category for f in ext.findings}
            user = f"Documento: {doc.name} ({doc.kind})\n\nContenido:\n<<<\n{doc.text[:12000]}\n>>>"
            try:
                assessment = await self.d.llm.structured(
                    MessageAssessment, prompts.DOCUMENT_ANALYST, user, name="document_analyst"
                )
            except Exception as exc:
                logger.warning("document_analyst LLM falló: %s", exc)
                continue
            for s in assessment.signals:
                if s.category != "positive_signal" and s.category in det_categories:
                    continue
                if not is_grounded(s.evidence, doc.text):
                    dropped += 1
                    continue
                kept += 1
                findings.append(
                    Finding(
                        category=s.category,
                        title=s.title[:160],
                        evidence=s.evidence[:600],
                        severity=s.severity,
                        source="document_analyst",
                        confidence=s.confidence,
                        location=doc.name[:300],
                    )
                )
            if assessment.claimed_company and not case.get("claimed_company"):
                case["claimed_company"] = assessment.claimed_company[:200]

        doc_context = "\n\n".join([state.get("doc_context") or "", *contexts]).strip()[-8000:]
        note = f"{len(docs)} documento(s) leído(s), {len(findings)} hallazgos"
        if kept or dropped:
            note += f"; LLM: {kept} señales verificadas, {dropped} descartadas por no estar en el texto"
        return {
            "case": CaseInput.model_validate(case).model_dump(mode="json"),
            "extracted": extracted,
            "findings": _dump(findings),
            "documents": [i.model_dump(mode="json") for i in infos],
            "doc_context": doc_context,
            "pending_documents": [],
            "pending_urls": [],
            "analyzed_urls": analyzed,
            **_done(state, "document_analyst", note),
        }

    # --------------------------------------------------------- message_analyst
    async def message_analyst(self, state: AgentState) -> dict[str, Any]:
        message = state.get("current_message", "")
        case = dict(state.get("case") or {})
        ext = analyze_text(message)
        findings = list(ext.findings)
        det_categories = {f.category for f in findings}
        note = f"{len(findings)} señales por heurística"

        user = f"Datos del caso:\n{_case_brief(case)}\n\nMensaje del contacto:\n<<<\n{message}\n>>>"
        try:
            assessment = await self.d.llm.structured(
                MessageAssessment, prompts.MESSAGE_ANALYST, user, name="message_analyst"
            )
        except Exception as exc:
            logger.warning("message_analyst LLM falló: %s", exc)
            assessment = None
            note += "; LLM no disponible"

        update: dict[str, Any] = {}
        if assessment:
            kept = dropped = 0
            for s in assessment.signals:
                if s.category != "positive_signal" and s.category in det_categories:
                    continue  # ya cubierto por la heurística: evita doble conteo
                if not is_grounded(s.evidence, message):
                    dropped += 1
                    continue
                findings.append(
                    Finding(
                        category=s.category,
                        title=s.title[:160],
                        evidence=s.evidence[:600],
                        severity=s.severity,
                        source="message_analyst",
                        confidence=s.confidence,
                    )
                )
                kept += 1
            note += f"; LLM: {kept} señales verificadas, {dropped} descartadas por no estar en el texto"
            if assessment.claimed_company and not case.get("claimed_company"):
                case["claimed_company"] = assessment.claimed_company[:200]
                update["case"] = case
        return {**update, "findings": _dump(findings), **_done(state, "message_analyst", note)}

    # ------------------------------------------------------- identity_verifier
    async def identity_verifier(self, state: AgentState) -> dict[str, Any]:
        case = state.get("case") or {}
        urls = [u for u in (state.get("extracted") or {}).get("urls", []) if "github.com" not in u]
        findings, domains = static_identity_checks(
            case.get("sender_email"),
            case.get("claimed_company"),
            case.get("company_website"),
            case.get("profile_url"),
            urls,
        )
        results = await asyncio.gather(
            *(self.d.lookup_domain.ainvoke({"domain": d}) for d in domains[:3]), return_exceptions=True
        )
        looked = 0
        for r in results:
            if isinstance(r, dict):
                looked += 1
                findings += domain_age_findings(DomainInfo.model_validate(r))
            else:
                logger.info("lookup_domain falló: %s", r)
        note = f"{len(findings)} hallazgos; {looked}/{len(domains[:3])} dominios consultados en RDAP"
        return {"findings": _dump(findings), **_done(state, "identity_verifier", note)}

    # ---------------------------------------------------------- repo_inspector
    async def repo_inspector(self, state: AgentState) -> dict[str, Any]:
        repo_url = (state.get("case") or {}).get("repo_url")
        result = await self.d.inspect_repository.ainvoke({"repo_url": repo_url})
        if not result.get("ok"):
            f = Finding(
                category="repo_reputation",
                title=REPO_UNREADABLE_TITLE,
                evidence=str(result.get("error"))[:400],
                severity=Severity.INFO,
                source="repo_inspector",
                confidence=0.5,
            )
            return {
                "findings": _dump([f]),
                "repo_assessment": None,
                **_done(state, "repo_inspector", f"error: {result.get('error')}"),
            }

        findings = [Finding.model_validate(f) for f in result["findings"]]
        assessment: dict[str, Any] | None = None
        user = (
            f"Repositorio: {repo_url}\nMetadatos: {json.dumps(result['meta'], ensure_ascii=False)}\n"
            f"Archivos: {result['total_files']} (escaneados {result['scanned_files']})\n\n"
            "Hallazgos del análisis estático:\n"
            + ("\n".join(f"- [{f.severity}] {f.title} @ {f.location}: {f.evidence}" for f in findings) or "- ninguno")
            + "\n\nArchivos clave:\n"
            + "\n".join(f"### {p}\n{c}" for p, c in result["key_files"].items())
        )
        try:
            ra = await self.d.llm.structured(RepoAssessment, prompts.REPO_INSPECTOR, user, name="repo_inspector")
            assessment = ra.model_dump()
        except Exception as exc:
            logger.warning("repo_inspector LLM falló: %s", exc)
        note = f"{result['scanned_files']} archivos escaneados, {len(findings)} hallazgos"
        if assessment:
            note += (
                f"; LLM: {'probablemente malicioso' if assessment['likely_malicious'] else 'sin evidencia concluyente'}"
            )
        return {"findings": _dump(findings), "repo_assessment": assessment, **_done(state, "repo_inspector", note)}

    # ------------------------------------------------------------ threat_intel
    async def threat_intel(self, state: AgentState) -> dict[str, Any]:
        findings = rank(dedupe(_findings(state)))
        negatives = [f for f in findings if f.category != "positive_signal"]
        query = (
            "Estafa de reclutamiento. "
            + "; ".join(f.title for f in negatives[:8])
            + ". "
            + (state.get("current_message") or state.get("doc_context") or "")[:600]
        )
        try:
            chunks = await self.d.search_knowledge_base.ainvoke(
                {"query": query[:2000], "top_k": self.d.settings.rag_top_k}
            )
        except Exception as exc:
            logger.warning("search_knowledge_base falló: %s", exc)
            chunks = []

        refs: dict[str, KBReference] = {}
        for c in chunks:
            meta = c["metadata"]
            sources = meta.get("sources") or []
            ref = KBReference(
                doc_id=meta.get("doc_id", "?"),
                title=meta.get("title", "?"),
                score=round(c["score"], 4),
                url=sources[0] if sources else None,
            )
            if ref.doc_id not in refs or ref.score > refs[ref.doc_id].score:
                refs[ref.doc_id] = ref
        context = "\n\n".join(c["text"][:1200] for c in chunks)

        new: list[Finding] = []
        categories = {f.category for f in negatives}
        strong_repo = any(
            f.category in REPO_CATEGORIES and f.severity in (Severity.HIGH, Severity.CRITICAL) for f in negatives
        )
        matched = [r for r in refs.values() if r.doc_id in CAMPAIGN_DOCS]
        if matched and ("code_execution_request" in categories or strong_repo):
            new.append(
                Finding(
                    category="known_campaign",
                    title="Coincide con campañas documentadas de entrevistas falsas (Contagious Interview)",
                    evidence="Patrones: " + ", ".join(r.title for r in matched[:3]),
                    severity=Severity.CRITICAL if strong_repo else Severity.HIGH,
                    source="threat_intel",
                    confidence=0.8 if strong_repo else 0.65,
                )
            )
        note = f"{len(chunks)} fragmentos recuperados de {len(refs)} documentos"
        return {
            "kb_refs": [r.model_dump() for r in refs.values()],
            "kb_context": context,
            "findings": _dump(new),
            **_done(state, "threat_intel", note),
        }

    # ----------------------------------------------------------- report_writer
    async def report_writer(self, state: AgentState) -> dict[str, Any]:
        findings = rank(dedupe(_findings(state)))
        if state.get("repo_assessment"):  # en un turno posterior sí se pudo leer el repo
            findings = [f for f in findings if f.title != REPO_UNREADABLE_TITLE]
        score, level = compute_score(findings)
        red_flags = [f for f in findings if f.category != "positive_signal"][:10]
        positives = [f.title for f in findings if f.category == "positive_signal"]

        user = (
            f"Nivel de riesgo: {level.value} (puntaje {score}/100)\n\n"
            f"Datos del caso:\n{_case_brief(state.get('case') or {})}\n\n"
            "Hallazgos:\n"
            + ("\n".join(f"- [{f.severity}] {f.title}: {f.evidence}" for f in findings[:20]) or "- ninguno")
            + f"\n\nEvaluación del repositorio: {json.dumps(state.get('repo_assessment'), ensure_ascii=False)}"
            + f"\n\nDocumentos de la búsqueda (extracto):\n{(state.get('doc_context') or 'ninguno')[:4000]}"
            + f"\n\nContexto de la base de conocimiento:\n{(state.get('kb_context') or '')[:4000]}"
            + f"\n\nConversación completa:\n{((state.get('case') or {}).get('message') or '(sin mensaje)')[:4000]}"
        )
        try:
            draft = await self.d.llm.structured(ReportDraft, prompts.REPORT_WRITER, user, name="report_writer")
        except Exception as exc:
            logger.warning("report_writer LLM falló: %s; uso plantilla", exc)
            draft = fallback_report(level, red_flags)

        verdict = Verdict(
            risk_level=level,
            risk_score=score,
            summary=draft.summary,
            red_flags=red_flags,
            positive_signals=list(dict.fromkeys([*positives, *draft.positive_signals])),
            recommendations=draft.recommendations,
            safe_next_steps=draft.safe_next_steps,
            references=[KBReference.model_validate(r) for r in state.get("kb_refs", [])],
            agents_run=list(state.get("completed", [])),
        )
        return {
            "verdict": verdict.model_dump(mode="json"),
            "messages": [AIMessage(content=f"[{level.value.upper()} {score}/100] {draft.summary}")],
            "steps": [*state.get("steps", []), f"report_writer: riesgo {level.value} ({score}/100)"],
        }
