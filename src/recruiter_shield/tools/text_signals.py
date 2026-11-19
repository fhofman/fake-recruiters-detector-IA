"""Heurísticas deterministas sobre el texto del mensaje (español e inglés).

Corren antes del LLM: aportan evidencia verificable y extraen entidades (URLs, emails, repos)
que el resto de los agentes usa. El LLM complementa con señales más sutiles.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from recruiter_shield.schemas import Finding, Severity

URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.I)
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
GITHUB_REPO_RE = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?=[/\s#?,;)]|$)", re.I)
OTHER_REPO_RE = re.compile(r"https?://(?:gitlab\.com|bitbucket\.org)/[\w./-]+", re.I)


@dataclass(frozen=True)
class _Rule:
    category: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    confidence: float = 0.75


def _rx(*alternatives: str) -> re.Pattern[str]:
    return re.compile("|".join(alternatives), re.I)


RULES: tuple[_Rule, ...] = (
    _Rule(
        "code_execution_request",
        "Pide clonar, instalar o ejecutar un proyecto",
        Severity.HIGH,
        _rx(
            r"\bgit clone\b",
            r"\bnpm (?:i|install|start|run)\b",
            r"\byarn (?:install|dev|start)\b",
            r"\bpnpm (?:i|install|dev)\b",
            r"\b(?:clone|clona|clonar|cloná)\b.{0,40}\b(?:repo|repositorio|project|proyecto)",
            r"\b(?:run|correr|corré|ejecutar|ejecutá|levantar|levantá)\b.{0,40}\b(?:project|proyecto|app|code|código|locally|localmente)",
            r"\b(?:open|abrí|abrir)\b.{0,30}\b(?:vs ?code|cursor)\b",
            r"\bfix (?:a|the) (?:bug|issue|error)\b",
            r"\b(?:arreglar|arreglá|resolver) (?:un|el) (?:bug|error)\b",
        ),
        0.8,
    ),
    _Rule(
        "code_execution_request",
        "Pide pegar un comando en la terminal (patrón ClickFix)",
        Severity.CRITICAL,
        _rx(
            r"\b(?:paste|pegá|pegar|copy|copiá)\b.{0,60}\b(?:terminal|powershell|cmd|consola)\b",
            r"\bcurl\b[^\n]{0,120}\|\s*(?:ba)?sh\b",
            r"powershell\s+-(?:enc|e|encodedcommand)\b",
            r"\b(?:camera|cámara|micrófono|microphone|driver)\b.{0,60}\b(?:fix|arreglar|update|actualizar)\b",
        ),
        0.85,
    ),
    _Rule(
        "off_platform",
        "Quiere mover la conversación a mensajería privada",
        Severity.MEDIUM,
        _rx(r"\btelegram\b", r"\bwhats ?app\b", r"\bsignal\b", r"\bdiscord\b", r"\bt\.me/", r"\bwa\.me/"),
        0.7,
    ),
    _Rule(
        "urgency",
        "Presión de tiempo o urgencia",
        Severity.LOW,
        _rx(
            r"\burgent(?:e|ly)?\b",
            r"\basap\b",
            r"\b(?:today|hoy mismo|antes de mañana|before tomorrow)\b",
            r"\bwithin (?:\d+|24|48) hours\b",
            r"\ben (?:las próximas )?(?:24|48) ?h(?:oras|s)?\b",
            r"\b(?:limited|pocos) (?:spots|cupos|vacantes)\b",
            r"\b(?:tenés|tienes|you have|only|solo|sólo|within|en)\s+\d{1,2}\s?(?:min|minutes|minutos)\b",
        ),
        0.6,
    ),
    _Rule(
        "payment_request",
        "Aparece un pago, depósito o cripto a cargo del candidato",
        Severity.HIGH,
        _rx(
            r"\b(?:deposit|depositar|depositá|depósito)\b",
            r"\b(?:usdt|usdc|bitcoin|btc|ethereum|eth|wallet|billetera)\b",
            r"\bgift ?cards?\b",
            r"\b(?:registration|training|onboarding) fee\b",
            r"\b(?:pagar|abonar) (?:un|el|la) (?:curso|kit|capacitación|inscripción)\b",
            r"\b(?:check|cheque)\b.{0,40}\b(?:equipment|equipo)\b",
        ),
        0.7,
    ),
    _Rule(
        "personal_data_request",
        "Pide documentos o datos sensibles antes de una oferta formal",
        Severity.HIGH,
        _rx(
            r"\bdni\b",
            r"\bpasaporte\b",
            r"\bpassport\b",
            r"\bselfie\b",
            r"\bcbu\b",
            r"\bcvu\b",
            r"\bclave fiscal\b",
            r"\bhome ?banking\b",
            r"\bssn\b",
            r"\bsocial security\b",
            r"\b(?:código|codigo|code) (?:de verificación|sms|verification)\b",
            r"\b(?:tarjeta de crédito|credit card)\b",
        ),
        0.75,
    ),
    _Rule(
        "social_engineering",
        "Oferta poco realista (salario alto / poco esfuerzo)",
        Severity.MEDIUM,
        _rx(
            r"\$\s?\d{2,3}[.,]?\d{3}\s*(?:/|per|por)\s*(?:month|mes)\b",
            r"\b\d{3,4}\s?(?:usd|u\$s|dólares)\s*(?:/|per|por|a la)\s*(?:hour|hora)\b",
            r"\bno experience (?:needed|required)\b",
            r"\bsin experiencia\b",
            r"\b(?:easy|fácil) money\b",
        ),
        0.55,
    ),
    _Rule(
        "known_campaign",
        "Temática cripto/Web3 frecuente en campañas de entrevistas falsas",
        Severity.LOW,
        _rx(
            r"\bweb3\b",
            r"\bdefi\b",
            r"\bnft\b",
            r"\bblockchain\b",
            r"\bdapp\b",
            r"\bsmart contracts?\b",
            r"\bcrypto(?:currency)?\b",
            r"\b[cd]ex\b",
            r"\b(?:crypto|cripto) ?exchange\b",
        ),
        0.5,
    ),
)


@dataclass
class TextExtraction:
    urls: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    github_repos: list[str] = field(default_factory=list)
    other_repos: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _snippet(text: str, start: int, end: int, pad: int = 50) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    return ("…" if s else "") + " ".join(text[s:e].split()) + ("…" if e < len(text) else "")


def analyze_text(text: str) -> TextExtraction:
    out = TextExtraction()
    out.urls = list(dict.fromkeys(u.rstrip(".,;:") for u in URL_RE.findall(text)))
    out.emails = list(dict.fromkeys(e.lower() for e in EMAIL_RE.findall(text)))
    out.github_repos = list(
        dict.fromkeys(f"https://github.com/{o}/{r.removesuffix('.git')}" for o, r in GITHUB_REPO_RE.findall(text))
    )
    out.other_repos = list(dict.fromkeys(OTHER_REPO_RE.findall(text)))

    seen: set[str] = set()
    for rule in RULES:
        m = rule.pattern.search(text)
        if not m or rule.title in seen:
            continue
        seen.add(rule.title)
        out.findings.append(
            Finding(
                category=rule.category,  # type: ignore[arg-type]
                title=rule.title,
                evidence=_snippet(text, m.start(), m.end()),
                severity=rule.severity,
                source="message_analyst",
                confidence=rule.confidence,
            )
        )
    if out.other_repos:
        out.findings.append(
            Finding(
                category="code_execution_request",
                title="Comparte un repositorio externo (GitLab/Bitbucket) para la prueba",
                evidence=out.other_repos[0],
                severity=Severity.MEDIUM,
                source="message_analyst",
                confidence=0.6,
            )
        )
    return out
