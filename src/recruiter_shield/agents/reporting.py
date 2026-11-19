"""Veredicto de respaldo cuando el LLM no está disponible: el sistema degrada, no se cae."""

from __future__ import annotations

from recruiter_shield.schemas import Finding, ReportDraft, RiskLevel

_SUMMARIES = {
    RiskLevel.CRITICAL: "Este contacto tiene señales muy fuertes de ser un reclutador falso o una prueba técnica maliciosa. No ejecutes nada de lo que te enviaron.",
    RiskLevel.HIGH: "Hay varias señales de alerta importantes. Tratalo como sospechoso hasta verificarlo por un canal oficial.",
    RiskLevel.MEDIUM: "Hay algunas señales de alerta. Verificá la identidad del reclutador antes de avanzar.",
    RiskLevel.LOW: "No se encontraron señales de alerta relevantes, aunque conviene confirmar la búsqueda por canales oficiales.",
}

_BASE_RECS = [
    "No ejecutes código, comandos ni instaladores enviados por el contacto en tu máquina personal o de trabajo.",
    "Verificá la búsqueda en la web oficial de la empresa y escribí al dominio oficial, no al mismo hilo.",
]


def fallback_report(level: RiskLevel, red_flags: list[Finding]) -> ReportDraft:
    recs = list(_BASE_RECS)
    cats = {f.category for f in red_flags}
    if cats & {"repo_auto_execution", "repo_install_script", "repo_remote_payload", "repo_obfuscation"}:
        recs.insert(
            0,
            "No abras el repositorio en VS Code ni corras npm install: contiene mecanismos de ejecución automática o código sospechoso.",
        )
    if cats & {"personal_data_request"}:
        recs.append("No envíes DNI, CBU, clave fiscal ni códigos de verificación antes de una oferta formal.")
    if cats & {"payment_request"}:
        recs.append("No pagues ni transfieras dinero o cripto: un empleador legítimo no cobra al candidato.")
    if level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        recs.append("Reportá el perfil en la plataforma donde te contactó.")
    summary = f"{_SUMMARIES[level]} Principal hallazgo: {red_flags[0].title}." if red_flags else _SUMMARIES[level]
    return ReportDraft(
        summary=summary,
        recommendations=recs,
        safe_next_steps=[
            "Si tenés que revisar código, hacelo en una máquina virtual descartable, sin credenciales ni wallets.",
            "Abrí proyectos desconocidos en Restricted Mode y usá npm install --ignore-scripts.",
        ],
    )
