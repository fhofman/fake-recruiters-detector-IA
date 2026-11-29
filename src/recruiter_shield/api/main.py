"""API HTTP (FastAPI, 100% async)."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Security, UploadFile, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from sse_starlette.sse import EventSourceResponse

from recruiter_shield import __version__
from recruiter_shield.config import Settings, get_settings
from recruiter_shield.observability import setup_logging, setup_tracing
from recruiter_shield.runtime import Runtime, get_thread, new_thread_id, open_runtime, run_turn, stream_turn
from recruiter_shield.schemas import AnalysisRequest, AnalysisResponse, CaseInput, FollowUpRequest, ThreadSummary
from recruiter_shield.security import RateLimiter, make_security_middleware
from recruiter_shield.tools.documents import DocumentError, extract_pdf

logger = logging.getLogger(__name__)
THREAD_ID_RE = re.compile(r"^[\w-]{6,64}$")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
WEB_DIR = Path(__file__).resolve().parent.parent / "web"


def get_runtime(request: Request) -> Runtime:
    return request.app.state.runtime


RuntimeDep = Annotated[Runtime, Depends(get_runtime)]


def create_app(settings: Settings | None = None, runtime_factory: Any = None) -> FastAPI:
    settings = settings or get_settings()
    setup_logging(settings.log_level)
    setup_tracing(settings)
    factory = runtime_factory or (lambda: open_runtime(settings))

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with factory() as runtime:
            app.state.runtime = runtime
            logger.info("Recruiter Shield listo: %s", runtime.health)
            yield

    app = FastAPI(
        title="Recruiter Shield API",
        version=__version__,
        description=(
            "Detecta reclutadores falsos y pruebas técnicas maliciosas combinando RAG, "
            "agentes coordinados por un Supervisor (LangGraph) y análisis estático de repositorios."
        ),
        lifespan=lifespan,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    app.middleware("http")(make_security_middleware(settings))

    def require_api_key(key: Annotated[str | None, Security(api_key_header)]) -> None:
        expected = settings.api_key.get_secret_value() if settings.api_key else None
        if expected and not (key and secrets.compare_digest(key, expected)):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "X-API-Key inválida o ausente")

    async def rate_limit(request: Request, runtime: RuntimeDep) -> None:
        await RateLimiter(runtime.cache, settings).check(request)

    auth = [Depends(require_api_key)]
    # Los endpoints que disparan el LLM llevan además rate limiting (protege el gasto de la API key)
    costly = [Depends(require_api_key), Depends(rate_limit)]

    async def resolve_thread(runtime: Runtime, thread_id: str | None) -> str:
        """Por defecto solo el servidor crea IDs: un thread_id desconocido no abre un caso nuevo (evita IDs débiles)."""
        if not thread_id:
            return new_thread_id()
        if not settings.allow_client_thread_ids and await get_thread(runtime, thread_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Caso inexistente: omití thread_id para empezar uno nuevo")
        return thread_id

    @app.exception_handler(ValidationError)
    async def _validation_error(_: Request, exc: ValidationError) -> JSONResponse:
        # Errores de validación internos (p. ej. un repo_url extraído del texto inválido)
        return JSONResponse(status_code=422, content={"detail": json.loads(exc.json())})

    @app.get("/health", tags=["ops"])
    async def health(runtime: RuntimeDep) -> dict[str, Any]:
        components = runtime.health
        if settings.environment == "prod":  # no exponer mensajes de error internos
            components = {k: v.split(":")[0].split(" (")[0] for k, v in components.items()}
        return {"status": "ok", "version": __version__, "components": components}

    @app.post(
        "/v1/analyses",
        response_model=AnalysisResponse,
        tags=["analyses"],
        dependencies=costly,
        summary="Analiza un contacto de reclutamiento (nuevo caso o continuación con thread_id)",
    )
    async def create_analysis(body: AnalysisRequest, runtime: RuntimeDep) -> AnalysisResponse:
        thread_id = await resolve_thread(runtime, body.thread_id)
        return await run_turn(runtime, thread_id, body.model_dump(exclude={"thread_id"}))

    @app.post(
        "/v1/analyses/stream",
        tags=["analyses"],
        dependencies=costly,
        summary="Igual que POST /v1/analyses pero emite eventos SSE por cada agente",
    )
    async def create_analysis_stream(body: AnalysisRequest, runtime: RuntimeDep) -> EventSourceResponse:
        thread_id = await resolve_thread(runtime, body.thread_id)

        async def events() -> AsyncIterator[dict[str, str]]:
            yield {"event": "thread", "data": json.dumps({"thread_id": thread_id})}
            async for ev in stream_turn(runtime, thread_id, body.model_dump(exclude={"thread_id"})):
                yield {"event": ev["event"], "data": json.dumps(ev["data"], ensure_ascii=False)}

        return EventSourceResponse(events())

    @app.post(
        "/v1/analyses/upload",
        response_model=AnalysisResponse,
        tags=["analyses"],
        dependencies=costly,
        summary="Analiza subiendo un PDF (búsqueda, proceso, prueba técnica). Todos los campos son opcionales",
        description=(
            "Formulario multipart. Mandá al menos una cosa: el PDF, el mensaje, un link o el repositorio. "
            "Con `thread_id` se agrega al caso existente."
        ),
    )
    async def create_analysis_upload(
        runtime: RuntimeDep,
        file: Annotated[UploadFile | None, File(description="PDF con la búsqueda o el proceso")] = None,
        message: Annotated[str | None, Form(description="Mensaje del reclutador")] = None,
        document_url: Annotated[str | None, Form(description="Link de Google Docs/Drive/Slides, PDF o web")] = None,
        repo_url: Annotated[str | None, Form(description="Repositorio de la prueba técnica")] = None,
        sender_name: Annotated[str | None, Form()] = None,
        sender_email: Annotated[str | None, Form()] = None,
        claimed_company: Annotated[str | None, Form()] = None,
        company_website: Annotated[str | None, Form()] = None,
        profile_url: Annotated[str | None, Form()] = None,
        channel: Annotated[str | None, Form(description="linkedin, email, telegram, whatsapp, discord u other")] = None,
        thread_id: Annotated[str | None, Form(description="Para continuar un caso existente")] = None,
    ) -> AnalysisResponse:
        raw = {
            "message": message,
            "document_url": document_url,
            "repo_url": repo_url,
            "sender_name": sender_name,
            "sender_email": sender_email,
            "claimed_company": claimed_company,
            "company_website": company_website,
            "profile_url": profile_url,
            "channel": channel,
            "thread_id": thread_id,
        }
        fields = {
            k: v.strip() for k, v in raw.items() if v and v.strip().lower() not in ("", "string")
        }  # Swagger manda "" en campos vacíos

        documents: list[dict[str, Any]] = []
        if file is not None and file.filename:
            data = await file.read(settings.document_max_bytes + 1)
            if len(data) > settings.document_max_bytes:
                raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "El PDF supera el tamaño máximo")
            try:
                doc = await asyncio.wait_for(
                    asyncio.to_thread(
                        extract_pdf,
                        data,
                        file.filename[:200],
                        "upload",
                        settings.document_max_chars,
                        None,
                        settings.document_max_pdf_pages,
                    ),
                    timeout=30,
                )
            except DocumentError as exc:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
            except TimeoutError as exc:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, "El PDF tardó demasiado en procesarse"
                ) from exc
            documents.append(doc.model_dump(mode="json"))

        if documents:
            # Con el PDF alcanza: el resto de los campos es opcional
            case = CaseInput.model_validate({k: v for k, v in fields.items() if k != "thread_id"})
            tid = fields.get("thread_id")
            if tid and not THREAD_ID_RE.match(tid):
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "thread_id inválido")
        else:
            # Sin PDF se exige al menos mensaje, link o repo (validador de AnalysisRequest)
            request = AnalysisRequest.model_validate(fields)
            case, tid = CaseInput.model_validate(request.model_dump(exclude={"thread_id"})), request.thread_id
        tid = await resolve_thread(runtime, tid)
        return await run_turn(runtime, tid, {**case.model_dump(), "documents": documents})

    @app.post(
        "/v1/analyses/{thread_id}/messages",
        response_model=AnalysisResponse,
        tags=["analyses"],
        dependencies=costly,
        summary="Agrega un mensaje nuevo al caso (p. ej. la respuesta del reclutador)",
    )
    async def follow_up(thread_id: str, body: FollowUpRequest, runtime: RuntimeDep) -> AnalysisResponse:
        if await get_thread(runtime, thread_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Caso inexistente")
        return await run_turn(runtime, thread_id, body.model_dump())

    @app.get(
        "/v1/analyses/{thread_id}",
        response_model=ThreadSummary,
        tags=["analyses"],
        dependencies=auth,
        summary="Estado persistido del caso (sobrevive reinicios gracias al Checkpointer)",
    )
    async def read_analysis(thread_id: str, runtime: RuntimeDep) -> ThreadSummary:
        summary = await get_thread(runtime, thread_id)
        if summary is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Caso inexistente")
        return summary

    # Interfaz web (HTML/CSS/JS estáticos, sin build). La API key la manda el propio navegador.
    if WEB_DIR.is_dir():

        @app.get("/", include_in_schema=False)
        async def root() -> RedirectResponse:
            return RedirectResponse("/ui/")

        app.mount("/ui", StaticFiles(directory=WEB_DIR, html=True), name="ui")

    return app


def app_factory() -> FastAPI:  # usado por uvicorn --factory
    return create_app()
