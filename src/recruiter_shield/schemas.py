"""Modelos Pydantic: entradas/salidas de la API, hallazgos de los agentes y salidas estructuradas del LLM."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

# ---------------------------------------------------------------------------
# Enums y constantes
# ---------------------------------------------------------------------------


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


WorkerName = Literal["document_analyst", "message_analyst", "identity_verifier", "repo_inspector", "threat_intel"]
WORKERS: tuple[str, ...] = (
    "document_analyst",
    "message_analyst",
    "identity_verifier",
    "repo_inspector",
    "threat_intel",
)
RouteTarget = Literal[
    "document_analyst", "message_analyst", "identity_verifier", "repo_inspector", "threat_intel", "report_writer"
]

FindingCategory = Literal[
    "social_engineering",
    "urgency",
    "code_execution_request",
    "off_platform",
    "payment_request",
    "personal_data_request",
    "impersonation",
    "identity",
    "domain",
    "repo_auto_execution",
    "repo_install_script",
    "repo_obfuscation",
    "repo_remote_payload",
    "repo_sensitive_access",
    "repo_reputation",
    "known_campaign",
    "document_threat",
    "positive_signal",
]

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_REPO_RE = re.compile(r"^(https://(github\.com)/[\w.-]+/[\w.-]+/?(\.git)?|local://[\w.-]+)$")


def _validate_email(v: str | None) -> str | None:
    if v and not _EMAIL_RE.match(v):
        raise ValueError("no es un email válido")
    return v.lower() if v else v


def _validate_repo_url(v: str | None) -> str | None:
    if v and not _REPO_RE.match(v):
        raise ValueError("debe ser https://github.com/<owner>/<repo> (o local://<fixture> en dev)")
    return v.rstrip("/").removesuffix(".git") if v else v


def _validate_https_url(v: str | None) -> str | None:
    if v and not re.match(r"^https?://[^\s/$.?#][^\s]*$", v, re.I):
        raise ValueError("debe ser una URL http(s) válida")
    return v


EmailStr = Annotated[str, Field(max_length=320), AfterValidator(_validate_email)]
RepoUrl = Annotated[str, Field(max_length=500), AfterValidator(_validate_repo_url)]
HttpUrlStr = Annotated[str, Field(max_length=1000), AfterValidator(_validate_https_url)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# Valores que Swagger UI y otros clientes mandan como "relleno" en campos que el usuario no completó
_PLACEHOLDERS = {"", "string", "null", "none", "undefined", "n/a", "-"}


class OptionalInputModel(StrictModel):
    """Entrada de usuario: campos vacíos o con el texto de ejemplo de Swagger ('string') se tratan como no enviados."""

    @model_validator(mode="before")
    @classmethod
    def _drop_placeholders(cls, data: object) -> object:
        if isinstance(data, dict):
            return {
                k: None if isinstance(v, str) and v.strip().lower() in _PLACEHOLDERS else v for k, v in data.items()
            }
        return data


# ---------------------------------------------------------------------------
# Hallazgos (salida común de todos los agentes)
# ---------------------------------------------------------------------------


class Finding(StrictModel):
    category: FindingCategory
    title: str = Field(max_length=160)
    evidence: str = Field(max_length=600, description="Fragmento textual o ruta que respalda el hallazgo.")
    severity: Severity
    source: WorkerName
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    location: str | None = Field(default=None, max_length=300, description="Archivo/línea si aplica.")


class KBReference(StrictModel):
    doc_id: str
    title: str
    score: float
    url: str | None = None


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


class CaseInput(OptionalInputModel):
    """Datos que el usuario aporta sobre el contacto sospechoso. Todos los campos son opcionales."""

    message: str | None = Field(
        default=None, max_length=20_000, description="Mensaje(s) del reclutador, pegados tal cual."
    )
    sender_name: str | None = Field(default=None, max_length=200)
    sender_email: EmailStr | None = None
    claimed_company: str | None = Field(default=None, max_length=200)
    company_website: str | None = Field(default=None, max_length=300)
    profile_url: str | None = Field(default=None, max_length=500, description="Perfil de LinkedIn u otra red.")
    repo_url: RepoUrl | None = Field(default=None, description="Repositorio de la 'prueba técnica'.")
    document_url: HttpUrlStr | None = Field(
        default=None,
        description="Link a la búsqueda / descripción del proceso: Google Docs, Drive, Slides, un PDF o una página web.",
    )
    channel: Literal["linkedin", "email", "telegram", "whatsapp", "discord", "other"] | None = None


INPUT_FIELDS = ("message", "document_url", "repo_url")
MISSING_INPUT = "Mandá al menos una de estas cosas: el mensaje, un documento (PDF o link) o el repositorio."


class AnalysisRequest(CaseInput):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "message": "Hi Federico, I'm connecting with engineers for a CEX project at AlphaNex. Open to chat?",
                    "claimed_company": "AlphaNex",
                    "company_website": "https://www.alpha-nex.de/",
                    "profile_url": "https://www.linkedin.com/in/ejemplo/",
                    "channel": "linkedin",
                },
                {"document_url": "https://docs.google.com/document/d/<id>/edit"},
            ]
        }
    )

    thread_id: str | None = Field(
        default=None, pattern=r"^[\w-]{6,64}$", description="Reutilizalo para continuar un caso existente."
    )

    @model_validator(mode="after")
    def _at_least_one_input(self) -> AnalysisRequest:
        if not any(getattr(self, f) for f in INPUT_FIELDS):
            raise ValueError(MISSING_INPUT)
        return self


class FollowUpRequest(OptionalInputModel):
    """Nuevo turno de un caso existente. Todo opcional, pero hace falta al menos un dato nuevo."""

    message: str | None = Field(default=None, max_length=20_000)
    document_url: HttpUrlStr | None = None
    repo_url: RepoUrl | None = None
    sender_email: EmailStr | None = None

    @model_validator(mode="after")
    def _at_least_one_input(self) -> FollowUpRequest:
        if not any(getattr(self, f) for f in (*INPUT_FIELDS, "sender_email")):
            raise ValueError(MISSING_INPUT)
        return self


class DocumentInfo(StrictModel):
    """Documento analizado (PDF subido o link)."""

    name: str
    source: Literal["upload", "url"]
    kind: str
    url: str | None = None
    pages: int | None = None
    chars: int = 0
    truncated: bool = False
    links_found: int = 0
    ok: bool = True
    error: str | None = None


class Verdict(StrictModel):
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    summary: str
    red_flags: list[Finding]
    positive_signals: list[str] = []
    recommendations: list[str]
    safe_next_steps: list[str] = []
    references: list[KBReference] = []
    agents_run: list[str] = []
    disclaimer: str = (
        "Análisis automatizado de apoyo. No reemplaza la verificación por canales oficiales de la empresa."
    )


class AnalysisResponse(StrictModel):
    thread_id: str
    verdict: Verdict
    findings: list[Finding]
    documents: list[DocumentInfo] = []
    steps: list[str] = Field(description="Secuencia de agentes ejecutados por el Supervisor en este turno.")


class ThreadSummary(StrictModel):
    thread_id: str
    turns: int
    case: CaseInput | None
    verdict: Verdict | None
    findings: list[Finding]
    documents: list[DocumentInfo] = []


# ---------------------------------------------------------------------------
# Salidas estructuradas del LLM
# ---------------------------------------------------------------------------


class RouteDecision(BaseModel):
    """Decisión del Supervisor sobre el próximo agente a ejecutar."""

    next: RouteTarget = Field(description="Próximo agente, o 'report_writer' para terminar.")
    reason: str = Field(description="Justificación breve (una oración).")


class LLMSignal(BaseModel):
    category: FindingCategory
    title: str = Field(description="Nombre corto de la señal.")
    evidence: str = Field(description="Cita textual exacta del mensaje que la respalda.")
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)


class MessageAssessment(BaseModel):
    signals: list[LLMSignal] = Field(description="Señales de alerta o positivas encontradas en el mensaje.")
    claimed_company: str | None = Field(default=None, description="Empresa que dice representar, si se menciona.")
    asks_to_run_code: bool = Field(description="¿Pide clonar, instalar o ejecutar código/comandos?")
    summary: str = Field(description="Resumen en 1-2 oraciones de lo que pide el contacto.")


class RepoAssessment(BaseModel):
    likely_malicious: bool
    explanation: str = Field(description="Interpretación de los hallazgos estáticos, sin inventar evidencia.")


class ReportDraft(BaseModel):
    summary: str = Field(description="Conclusión en 2-4 oraciones, en español rioplatense, dirigida al usuario.")
    recommendations: list[str] = Field(description="Acciones concretas, ordenadas por prioridad.")
    safe_next_steps: list[str] = Field(description="Cómo seguir de forma segura si quiere continuar el proceso.")
    positive_signals: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Entradas de tools (validadas con Pydantic)
# ---------------------------------------------------------------------------


class RepoFetchInput(StrictModel):
    repo_url: RepoUrl = Field(description="URL del repositorio a inspeccionar (nunca se ejecuta).")


class DomainLookupInput(StrictModel):
    domain: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9-]{1,63})+$", max_length=253)


class DocumentFetchInput(StrictModel):
    url: HttpUrlStr = Field(description="Link público al documento (Google Docs/Drive/Slides, PDF o página web).")


class KnowledgeSearchInput(StrictModel):
    query: str = Field(min_length=3, max_length=2000)
    top_k: int = Field(default=4, ge=1, le=10)
    categories: list[str] | None = None
