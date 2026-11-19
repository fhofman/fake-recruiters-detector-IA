"""Distancia de edición simple para detectar typosquatting y dominios parecidos."""

from __future__ import annotations

from collections.abc import Iterable


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def closest(value: str, candidates: Iterable[str], max_distance: int) -> str | None:
    """Candidato más cercano con 0 < distancia <= max_distance (ignora coincidencias exactas)."""
    best: tuple[int, str] | None = None
    for c in candidates:
        if abs(len(c) - len(value)) > max_distance or len(c) < 4:
            continue
        d = levenshtein(value, c)
        if 0 < d <= max_distance and (best is None or d < best[0]):
            best = (d, c)
    return best[1] if best else None
