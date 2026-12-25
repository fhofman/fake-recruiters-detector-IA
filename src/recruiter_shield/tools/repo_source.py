"""Obtención de repositorios para análisis estático. NUNCA se clona ni se ejecuta nada.

- GitHubRepoSource: usa la API REST y raw.githubusercontent.com con httpx asíncrono.
- LocalRepoSource: lee fixtures inofensivos de samples/repos (local://<nombre>), solo en dev.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Protocol

import httpx
from pydantic import BaseModel, Field

from recruiter_shield.cache import Cache

logger = logging.getLogger(__name__)

# Archivos que siempre interesa leer, aunque no sean código
PRIORITY_PATTERNS = (
    re.compile(r"(^|/)package\.json$"),
    re.compile(r"(^|/)\.vscode/[^/]+\.json$"),
    re.compile(r"(^|/)\.devcontainer/"),
    re.compile(r"(^|/)(Makefile|Dockerfile|setup\.py|pyproject\.toml|requirements[^/]*\.txt)$"),
    re.compile(r"\.(sh|bat|cmd|ps1)$"),
)
CODE_EXT = {".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".py", ".json", ".sh", ".ps1", ".bat", ".cmd"}
# Extensiones que normalmente son binarias; si contienen texto tipo JS es una señal fuerte.
DISGUISE_EXT = {".woff", ".woff2", ".ttf", ".otf", ".eot", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".mp3"}
SKIP_DIRS = ("node_modules/", "dist/", "build/", ".next/", "vendor/", ".git/")


class RepoMeta(BaseModel):
    full_name: str
    default_branch: str = "main"
    created_at: datetime | None = None
    pushed_at: datetime | None = None
    stars: int = 0
    forks: int = 0
    is_fork: bool = False
    owner_created_at: datetime | None = None
    owner_public_repos: int | None = None
    commit_count: int | None = None


class RepoSnapshot(BaseModel):
    url: str
    meta: RepoMeta
    paths: list[str] = Field(description="Todas las rutas del árbol (hasta el límite configurado).")
    files: dict[str, str] = Field(description="Contenido textual de los archivos seleccionados.")
    truncated: bool = False


class RepoSource(Protocol):
    async def fetch(self, repo_url: str) -> RepoSnapshot: ...


class RepoFetchError(RuntimeError):
    pass


def select_files(paths: list[str], max_files: int) -> list[str]:
    """Prioriza configuración y scripts; después código; después archivos 'disfrazados'."""
    candidates = [p for p in paths if not any(d in p for d in SKIP_DIRS)]
    priority = sorted(
        (p for p in candidates if any(rx.search(p) for rx in PRIORITY_PATTERNS)),
        key=lambda p: next(i for i, rx in enumerate(PRIORITY_PATTERNS) if rx.search(p)),
    )
    disguised = [p for p in candidates if PurePosixPath(p).suffix.lower() in DISGUISE_EXT]
    code = [p for p in candidates if PurePosixPath(p).suffix.lower() in CODE_EXT and p not in priority]
    code.sort(key=lambda p: (p.count("/"), p))
    ordered = list(dict.fromkeys(priority + disguised[:20] + code))
    return ordered[:max_files]


def _decode(raw: bytes) -> str | None:
    """Devuelve texto si el contenido parece texto (aunque la extensión diga 'fuente' o 'imagen')."""
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class GitHubRepoSource:
    def __init__(
        self,
        client: httpx.AsyncClient,
        cache: Cache,
        *,
        api_url: str,
        token: str | None,
        max_tree: int,
        max_scanned: int,
        max_file_bytes: int,
        cache_ttl_s: int,
    ) -> None:
        self._client = client
        self._cache = cache
        self._api = api_url.rstrip("/")
        self._headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"
        self._max_tree = max_tree
        self._max_scanned = max_scanned
        self._max_file_bytes = max_file_bytes
        self._ttl = cache_ttl_s
        self._sem = asyncio.Semaphore(8)

    async def _get_json(self, url: str, **params: str) -> dict | list:
        resp = await self._client.get(url, headers=self._headers, params=params or None)
        if resp.status_code == 404:
            raise RepoFetchError(f"No encontrado: {url}")
        if resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0":
            raise RepoFetchError("Límite de la API de GitHub alcanzado; configurá GITHUB_TOKEN")
        resp.raise_for_status()
        return resp.json()

    async def _commit_count(self, owner: str, repo: str) -> int | None:
        resp = await self._client.get(
            f"{self._api}/repos/{owner}/{repo}/commits", headers=self._headers, params={"per_page": "1"}
        )
        if resp.status_code != 200:
            return None
        link = resp.headers.get("link", "")
        m = re.search(r'[?&]page=(\d+)>; rel="last"', link)
        return int(m.group(1)) if m else len(resp.json())

    async def _raw(self, owner: str, repo: str, branch: str, path: str) -> tuple[str, str | None]:
        async with self._sem:
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            try:
                resp = await self._client.get(url)
            except httpx.HTTPError as exc:
                logger.info("No se pudo leer %s: %s", path, exc)
                return path, None
            if resp.status_code != 200 or len(resp.content) > self._max_file_bytes:
                return path, None
            return path, _decode(resp.content)

    async def fetch(self, repo_url: str) -> RepoSnapshot:
        cache_key = f"repo:{repo_url}"
        if cached := await self._cache.get_json(cache_key):
            return RepoSnapshot.model_validate(cached)

        owner, repo = repo_url.removeprefix("https://github.com/").split("/")[:2]
        try:
            info, commits = await asyncio.gather(
                self._get_json(f"{self._api}/repos/{owner}/{repo}"), self._commit_count(owner, repo)
            )
            assert isinstance(info, dict)
            branch = info.get("default_branch") or "main"
            user, tree = await asyncio.gather(
                self._get_json(f"{self._api}/users/{owner}"),
                self._get_json(f"{self._api}/repos/{owner}/{repo}/git/trees/{branch}", recursive="1"),
            )
        except httpx.HTTPError as exc:
            raise RepoFetchError(f"Error consultando GitHub: {exc}") from exc
        assert isinstance(user, dict) and isinstance(tree, dict)

        blobs = [t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"]
        truncated = bool(tree.get("truncated")) or len(blobs) > self._max_tree
        paths = blobs[: self._max_tree]
        selected = select_files(paths, self._max_scanned)
        results = await asyncio.gather(*(self._raw(owner, repo, branch, p) for p in selected))

        snapshot = RepoSnapshot(
            url=repo_url,
            meta=RepoMeta(
                full_name=info.get("full_name", f"{owner}/{repo}"),
                default_branch=branch,
                created_at=_parse_dt(info.get("created_at")),
                pushed_at=_parse_dt(info.get("pushed_at")),
                stars=info.get("stargazers_count", 0),
                forks=info.get("forks_count", 0),
                is_fork=info.get("fork", False),
                owner_created_at=_parse_dt(user.get("created_at")),
                owner_public_repos=user.get("public_repos"),
                commit_count=commits,
            ),
            paths=paths,
            files={p: c for p, c in results if c is not None},
            truncated=truncated,
        )
        await self._cache.set_json(cache_key, snapshot.model_dump(mode="json"), self._ttl)
        return snapshot


class LocalRepoSource:
    """Lee fixtures de samples/repos. Los metadatos se toman de un `_meta.json` opcional."""

    def __init__(self, base_dir: Path, *, max_scanned: int, max_file_bytes: int) -> None:
        self._base = base_dir.resolve()
        self._max_scanned = max_scanned
        self._max_file_bytes = max_file_bytes

    def _read_sync(self, name: str) -> RepoSnapshot:
        root = (self._base / name).resolve()
        if not root.is_relative_to(self._base) or not root.is_dir():
            raise RepoFetchError(f"Fixture local inexistente: {name}")
        paths = sorted(
            p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p.name != "_meta.json"
        )
        files: dict[str, str] = {}
        for rel in select_files(paths, self._max_scanned):
            raw = (root / rel).read_bytes()
            if len(raw) <= self._max_file_bytes and (text := _decode(raw)) is not None:
                files[rel] = text
        meta_file = root / "_meta.json"
        meta = (
            RepoMeta.model_validate_json(meta_file.read_text())
            if meta_file.exists()
            else RepoMeta(full_name=f"local/{name}", created_at=datetime.now(UTC))
        )
        return RepoSnapshot(url=f"local://{name}", meta=meta, paths=paths, files=files)

    async def fetch(self, repo_url: str) -> RepoSnapshot:
        return await asyncio.to_thread(self._read_sync, repo_url.removeprefix("local://"))


# Fixture inerte que usa el ejemplo "Prueba técnica con malware" de la web: se puede analizar también en prod.
DEMO_REPOS = frozenset({"local://interview-task-malicious"})


class CompositeRepoSource:
    """Con `allow_all_local=False` (prod) solo se leen los fixtures de DEMO_REPOS."""

    def __init__(self, github: RepoSource, local: RepoSource, *, allow_all_local: bool) -> None:
        self._github = github
        self._local = local
        self._allow_all_local = allow_all_local

    async def fetch(self, repo_url: str) -> RepoSnapshot:
        if repo_url.startswith("local://"):
            if not self._allow_all_local and repo_url not in DEMO_REPOS:
                raise RepoFetchError("Repos locales deshabilitados (ALLOW_LOCAL_REPOS=false)")
            return await self._local.fetch(repo_url)
        return await self._github.fetch(repo_url)
