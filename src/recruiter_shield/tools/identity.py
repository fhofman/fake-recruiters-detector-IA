"""Verificación de identidad del contacto: dominio del email, antigüedad (RDAP), suplantación de marcas."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from recruiter_shield.cache import Cache
from recruiter_shield.schemas import Finding, Severity
from recruiter_shield.tools.similarity import closest

logger = logging.getLogger(__name__)

FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "yahoo.com.ar",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "gmx.com",
    "mail.com",
    "yandex.com",
    "zoho.com",
    "tutanota.com",
    "hotmail.com.ar",
    "outlook.es",
}
# Marcas frecuentemente suplantadas (global + Argentina/LatAm)
BRAND_DOMAINS = {
    "coinbase.com",
    "binance.com",
    "kraken.com",
    "crypto.com",
    "ripple.com",
    "chainalysis.com",
    "consensys.io",
    "google.com",
    "microsoft.com",
    "apple.com",
    "meta.com",
    "amazon.com",
    "netflix.com",
    "openai.com",
    "anthropic.com",
    "nvidia.com",
    "stripe.com",
    "paypal.com",
    "mercadolibre.com",
    "globant.com",
    "despegar.com",
    "uala.com.ar",
    "naranjax.com",
    "accenture.com",
    "deloitte.com",
    "ibm.com",
    "oracle.com",
}
LEGIT_ATS = (
    "greenhouse.io",
    "lever.co",
    "myworkdayjobs.com",
    "ashbyhq.com",
    "smartrecruiters.com",
    "teamtailor.com",
    "workable.com",
    "bamboohr.com",
    "breezy.hr",
)


class DomainInfo(BaseModel):
    domain: str
    registered_at: datetime | None = None
    registrar: str | None = None
    found: bool = True
    error: str | None = None


def domain_of(value: str | None) -> str | None:
    if not value:
        return None
    if "@" in value:
        return value.rsplit("@", 1)[1].lower()
    host = urlparse(value if "://" in value else f"https://{value}").hostname or ""
    return host.lower().removeprefix("www.") or None


def registrable(domain: str) -> str:
    """Aproximación al dominio registrable (sin lista de sufijos públicos completa)."""
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "co", "net", "org", "gob", "gov", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class RdapClient:
    def __init__(self, client: httpx.AsyncClient, cache: Cache, base_url: str, ttl_s: int) -> None:
        self._client = client
        self._cache = cache
        self._base = base_url.rstrip("/")
        self._ttl = ttl_s

    async def lookup(self, domain: str) -> DomainInfo:
        key = f"rdap:{domain}"
        if cached := await self._cache.get_json(key):
            return DomainInfo.model_validate(cached)
        try:
            resp = await self._client.get(f"{self._base}/domain/{domain}", follow_redirects=True)
        except httpx.HTTPError as exc:
            return DomainInfo(domain=domain, found=False, error=str(exc))
        if resp.status_code == 404:
            info = DomainInfo(domain=domain, found=False, error="dominio no encontrado en RDAP")
        elif resp.status_code != 200:
            return DomainInfo(domain=domain, found=False, error=f"RDAP HTTP {resp.status_code}")
        else:
            data = resp.json()
            reg = next(
                (e.get("eventDate") for e in data.get("events", []) if e.get("eventAction") == "registration"), None
            )
            registrar = next(
                (
                    v[3]
                    for ent in data.get("entities", [])
                    if "registrar" in ent.get("roles", [])
                    for v in (ent.get("vcardArray") or [None, []])[1]
                    if v and v[0] == "fn"
                ),
                None,
            )
            info = DomainInfo(
                domain=domain,
                registered_at=datetime.fromisoformat(reg.replace("Z", "+00:00")) if reg else None,
                registrar=registrar,
            )
        await self._cache.set_json(key, info.model_dump(mode="json"), self._ttl)
        return info


def _f(category: str, title: str, evidence: str, severity: Severity, conf: float = 0.75) -> Finding:
    return Finding(
        category=category,
        title=title,
        evidence=evidence[:400],
        severity=severity,  # type: ignore[arg-type]
        source="identity_verifier",
        confidence=conf,
    )


def static_identity_checks(
    sender_email: str | None,
    claimed_company: str | None,
    company_website: str | None,
    profile_url: str | None,
    urls_in_message: list[str],
) -> tuple[list[Finding], list[str]]:
    """Chequeos que no requieren red. Devuelve (hallazgos, dominios a consultar en RDAP)."""
    findings: list[Finding] = []
    to_lookup: list[str] = []
    email_domain = domain_of(sender_email)
    site_domain = domain_of(company_website)

    if email_domain:
        if email_domain in FREE_EMAIL_DOMAINS:
            sev = Severity.MEDIUM if claimed_company else Severity.LOW
            findings.append(
                _f(
                    "identity",
                    "Escribe desde un correo gratuito en nombre de una empresa",
                    f"{sender_email} (empresa: {claimed_company or 'no indicada'})",
                    sev,
                    0.7,
                )
            )
        else:
            to_lookup.append(registrable(email_domain))
            if lookalike := closest(registrable(email_domain), BRAND_DOMAINS, max_distance=2):
                findings.append(
                    _f(
                        "impersonation",
                        f"Dominio del email parecido a '{lookalike}'",
                        f"{email_domain} vs {lookalike}",
                        Severity.HIGH,
                        0.8,
                    )
                )
            company_token = re.sub(r"[^a-z0-9]", "", (claimed_company or "").lower())
            if company_token and len(company_token) >= 4:
                for brand in BRAND_DOMAINS:
                    brand_token = brand.split(".")[0]
                    if brand_token == company_token and registrable(email_domain) != brand:
                        findings.append(
                            _f(
                                "impersonation",
                                f"Dice ser de {claimed_company} pero el dominio no es {brand}",
                                f"email: {email_domain}",
                                Severity.HIGH,
                                0.85,
                            )
                        )
                        break

    if site_domain:
        to_lookup.append(registrable(site_domain))
        if (
            email_domain
            and email_domain not in FREE_EMAIL_DOMAINS
            and registrable(email_domain) != registrable(site_domain)
        ):
            findings.append(
                _f(
                    "identity",
                    "El dominio del email no coincide con el sitio de la empresa",
                    f"email: {email_domain} / sitio: {site_domain}",
                    Severity.MEDIUM,
                    0.7,
                )
            )
        elif email_domain and registrable(email_domain) == registrable(site_domain):
            findings.append(
                _f(
                    "positive_signal",
                    "El email coincide con el dominio del sitio de la empresa",
                    email_domain,
                    Severity.INFO,
                    0.6,
                )
            )

    for url in urls_in_message:
        host = domain_of(url) or ""
        if any(host.endswith(ats) for ats in LEGIT_ATS):
            findings.append(
                _f("positive_signal", "La búsqueda está publicada en un ATS reconocido", url, Severity.INFO, 0.6)
            )
        elif lookalike := closest(registrable(host), BRAND_DOMAINS, max_distance=2) if host else None:
            findings.append(_f("impersonation", f"Link a un dominio parecido a '{lookalike}'", url, Severity.HIGH, 0.8))

    if profile_url and "linkedin.com/in/" not in profile_url.lower():
        findings.append(_f("identity", "El perfil compartido no es de LinkedIn", profile_url, Severity.LOW, 0.4))

    return findings, list(dict.fromkeys(to_lookup))


def domain_age_findings(info: DomainInfo, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(UTC)
    if not info.found:
        if info.error == "dominio no encontrado en RDAP":
            return [_f("domain", "El dominio no figura registrado", info.domain, Severity.HIGH, 0.6)]
        return []
    if not info.registered_at:
        return []
    days = (now - info.registered_at).days
    evidence = f"{info.domain} registrado el {info.registered_at.date()} ({days} días)"
    if days < 90:
        return [_f("domain", "Dominio registrado hace menos de 3 meses", evidence, Severity.HIGH, 0.85)]
    if days < 365:
        return [_f("domain", "Dominio registrado hace menos de un año", evidence, Severity.MEDIUM, 0.7)]
    if days > 5 * 365:
        return [_f("positive_signal", "Dominio con más de 5 años de antigüedad", evidence, Severity.INFO, 0.6)]
    return []
