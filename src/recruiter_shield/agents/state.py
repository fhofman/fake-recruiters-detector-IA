"""Estado del grafo y dependencias inyectadas.

El estado guarda solo tipos serializables (dicts, listas, mensajes de LangChain) para que el
Checkpointer de Postgres lo persista sin depender de clases propias.
"""

from __future__ import annotations

import operator
from dataclasses import dataclass
from typing import Annotated, Any, TypedDict

from langchain_core.messages import AnyMessage
from langchain_core.tools import StructuredTool
from langgraph.graph.message import add_messages

from recruiter_shield.config import Settings
from recruiter_shield.llm import StructuredLLM


class AgentState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    case_update: dict[str, Any]  # entrada del turno (se consume en intake)
    case: dict[str, Any]  # CaseInput acumulado
    current_message: str  # mensaje nuevo de este turno ("" si solo vino un documento)
    pending_documents: list[dict[str, Any]]  # PDFs subidos en este turno, ya extraídos (se vacía al analizarlos)
    pending_urls: list[str]  # links a documentos pendientes de leer en este turno
    analyzed_urls: list[str]  # links ya leídos (no se vuelven a descargar en turnos siguientes)
    documents: Annotated[list[dict[str, Any]], operator.add]  # DocumentInfo de todo el caso
    doc_context: str  # extracto de los documentos para el redactor final
    extracted: dict[str, list[str]]  # URLs, emails, repos detectados en los mensajes
    findings: Annotated[list[dict[str, Any]], operator.add]  # acumulado entre turnos
    completed: list[str]  # agentes ejecutados en el turno actual
    steps: list[str]  # bitácora del Supervisor en el turno actual
    supervisor_steps: int
    repo_assessment: dict[str, Any] | None
    kb_refs: list[dict[str, Any]]
    kb_context: str
    verdict: dict[str, Any] | None
    turns: int


@dataclass
class Deps:
    settings: Settings
    llm: StructuredLLM
    inspect_repository: StructuredTool
    fetch_document: StructuredTool
    lookup_domain: StructuredTool
    search_knowledge_base: StructuredTool
