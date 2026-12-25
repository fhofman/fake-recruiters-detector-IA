"""Puntaje de riesgo determinista. El LLM explica el veredicto, pero no decide el número."""

from __future__ import annotations

from recruiter_shield.schemas import Finding, RiskLevel, Severity

WEIGHTS = {Severity.CRITICAL: 40, Severity.HIGH: 20, Severity.MEDIUM: 10, Severity.LOW: 4, Severity.INFO: 0}
REPO_CATEGORIES = {
    "repo_auto_execution",
    "repo_install_script",
    "repo_obfuscation",
    "repo_remote_payload",
    "repo_sensitive_access",
}
# Hallazgo de repo_inspector cuando no pudo leer el repo: lo no revisado no se puede informar como riesgo bajo
REPO_UNREADABLE_TITLE = "No se pudo analizar el repositorio"
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def repo_evidence(findings: list[Finding]) -> tuple[bool, bool]:
    """(hay señales fuertes en el repo, son concluyentes).

    Una sola clase de señal alta (por ejemplo, un postinstall propio) también aparece en repos legítimos. Es
    concluyente si hay una señal crítica o si se combinan señales altas de dos o más categorías.
    """
    strong = [f for f in findings if f.category in REPO_CATEGORIES and f.severity in (Severity.HIGH, Severity.CRITICAL)]
    conclusive = any(f.severity == Severity.CRITICAL for f in strong) or len({f.category for f in strong}) >= 2
    return bool(strong), conclusive


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple[str, str, str], Finding] = {}
    for f in findings:
        key = (f.source, f.title, f.location or "")
        if key not in seen or f.confidence > seen[key].confidence:
            seen[key] = f
    return list(seen.values())


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f.severity), -f.confidence))


def level_for(score: int) -> RiskLevel:
    if score >= 80:
        return RiskLevel.CRITICAL
    if score >= 55:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def compute_score(findings: list[Finding]) -> tuple[int, RiskLevel]:
    negatives = [f for f in findings if f.category != "positive_signal"]
    positives = [f for f in findings if f.category == "positive_signal"]

    raw = sum(WEIGHTS[f.severity] * f.confidence for f in negatives)
    raw -= min(15, 5 * len(positives))
    score = max(0, min(100, round(raw)))

    # Reglas de escalamiento: combinaciones que por sí solas justifican un piso de riesgo
    categories = {f.category for f in negatives}
    strong_repo, _ = repo_evidence(negatives)
    if any(f.severity == Severity.CRITICAL and f.confidence >= 0.8 for f in negatives):
        score = max(score, 85)
    if "code_execution_request" in categories and strong_repo:
        score = max(score, 92)
    if any(
        f.category in {"payment_request", "personal_data_request"} and f.severity in (Severity.HIGH, Severity.CRITICAL)
        for f in negatives
    ):
        score = max(score, 60)
    if any(f.source == "repo_inspector" and f.title == REPO_UNREADABLE_TITLE for f in negatives):
        score = max(score, 25)
    return score, level_for(score)
