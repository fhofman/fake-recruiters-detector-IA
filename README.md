# 🛡️ Recruiter Shield

**Detector de reclutadores falsos y pruebas técnicas maliciosas.**
Sistema de IA de grado de producción que combina **RAG híbrido**, **agentes coordinados por un Supervisor
(LangGraph)**, una **API FastAPI 100% asíncrona** y **trazabilidad completa con Arize Phoenix**.

> Entrega final — *Sistema Intelligence de grado de producción*.

---

## El problema

Desde al menos 2023, campañas como **Contagious Interview** (MITRE ATT&CK G1052, atribuida a actores
vinculados a Corea del Norte) se hacen pasar por reclutadores para que desarrolladores ejecuten una
"prueba técnica". Basta con correr `npm install` (scripts `postinstall`) o **simplemente abrir el
proyecto en VS Code** (tareas con `runOn: folderOpen`) para instalar malware que roba credenciales,
cookies, claves SSH y wallets, y que puede servir de puerta de entrada a la empresa donde trabaja la víctima.
En paralelo hay estafas más clásicas: tareas pagas que piden depósitos en cripto, robo de identidad
con "onboarding" falso (DNI, CBU, clave fiscal) y el patrón *ClickFix* ("pegá este comando para arreglar la cámara").

**Recruiter Shield** recibe lo que tengas del supuesto reclutador (el mensaje, el **PDF o link de Google
con la búsqueda y el proceso**, el repositorio de la prueba, o cualquier combinación; **todo es opcional**,
alcanza con una sola cosa) y devuelve un veredicto explicable: nivel de riesgo, evidencia concreta, campañas conocidas que
coinciden y qué hacer. **Nunca ejecuta el código analizado**: el análisis de repositorios es estático.

---

## Arquitectura

```mermaid
flowchart LR
    U[Usuario / proceso automatizado] -->|POST /v1/analyses| API[FastAPI async<br/>Pydantic in/out]
    API --> G[Grafo LangGraph<br/>Supervisor + 4 agentes]
    G <-->|checkpoints por thread_id| PG[(Postgres<br/>AsyncPostgresSaver)]
    G -->|LLM async| LLM[OpenAI / Anthropic<br/>init_chat_model]
    G -->|búsqueda híbrida| QD[(Qdrant<br/>denso + BM25, RRF)]
    G -->|httpx async| GH[GitHub API<br/>raw.githubusercontent]
    G -->|httpx async| RD[RDAP<br/>antigüedad de dominios]
    G -->|httpx async + pypdf| DOC[Documentos<br/>PDF, Google Docs/Drive/Slides, web]
    GH & RD -.caché.-> RE[(Redis)]
    G -.OpenTelemetry / OpenInference.-> PX[Arize Phoenix<br/>trazas + sesiones]
```

| Componente | Tecnología | Rol |
|---|---|---|
| API | FastAPI + Uvicorn, SSE | Endpoints async, validación Pydantic, streaming de eventos por agente, API key opcional |
| Orquestación | LangGraph 1.x | Patrón Supervisor con `Command`, estado tipado, guardrails |
| Persistencia | `AsyncPostgresSaver` | Las conversaciones sobreviven reinicios del servidor (SQLite/memoria en dev/tests) |
| RAG | Qdrant + embeddings densos (OpenAI) + BM25 (fastembed) | Recuperación híbrida con fusión RRF y filtros por metadatos |
| Caché | Redis (`redis.asyncio`) | Respuestas de GitHub y RDAP con TTL; fallback en memoria |
| Observabilidad | Arize Phoenix + OpenInference | Spans de grafo, nodos, LLM (prompts, tokens), tools y retrieval; sesiones por caso |

---

## Grafo de agentes

```mermaid
flowchart TD
    START([inicio]) --> intake[intake<br/>normaliza el caso, extrae URLs/emails/repos,<br/>resetea el turno]
    intake --> supervisor{{Supervisor<br/>LLM + guardrails}}
    supervisor -.->|si hay PDF o link: primero| DA[document_analyst<br/>lee PDF / Google Docs,<br/>extrae links, repos y señales]
    supervisor -.->|si hay mensaje| MA[message_analyst<br/>heurísticas + LLM<br/>con citas verificadas]
    supervisor -.->|si hay email/sitio/URLs| IV[identity_verifier<br/>dominio, suplantación,<br/>RDAP]
    supervisor -.->|si hay repo| RI[repo_inspector<br/>análisis estático<br/>+ interpretación LLM]
    supervisor -.->|con hallazgos| TI[threat_intel<br/>RAG híbrido sobre<br/>campañas conocidas]
    DA --> supervisor
    MA --> supervisor
    IV --> supervisor
    RI --> supervisor
    TI --> supervisor
    supervisor -.->|evidencia suficiente| RW[report_writer<br/>score determinista<br/>+ redacción LLM]
    RW --> END([fin])
```

> El diagrama "oficial" generado desde el código está en [`docs/graph.mmd`](docs/graph.mmd)
> (`python scripts/export_graph.py`).

**Cómo decide el Supervisor.** Si hay documentos (PDF o link), el primer paso es `document_analyst`, porque
suelen traer el link al repo, emails y el proceso completo; si no, `message_analyst`. Después, un LLM elige el
próximo agente entre los **disponibles** (aplicables al caso y no ejecutados en el turno) y justifica la
decisión, que queda registrada en `steps` y en la traza. Guardrails deterministas:

- no puede elegir un agente no disponible (fallback al orden por defecto);
- **no puede cerrar el caso con un repositorio sin inspeccionar**;
- límite de pasos (`SUPERVISOR_MAX_STEPS`);
- si el LLM falla, el ruteo sigue con un orden determinista.

**Los especialistas**

| Agente | Herramientas (Pydantic `args_schema`) | Qué aporta |
|---|---|---|
| `document_analyst` | `fetch_document` (Google Docs/Drive/Slides/Sheets, PDFs, páginas web) + pypdf + LLM | Lee el PDF subido o el link con la búsqueda y el proceso. Detecta pasos peligrosos del proceso (instalar/ejecutar, pagos, DNI/CBU), elementos activos del PDF (JavaScript, `/Launch`, adjuntos), y extrae links, emails y **el repo de la prueba, que después se inspecciona**. Citas del LLM verificadas contra el texto. Protección SSRF y límites de tamaño. |
| `message_analyst` | heurísticas regex ES/EN + LLM (`MessageAssessment`) | Pedidos de ejecutar código, ClickFix, urgencia, mensajería privada, pagos/cripto, datos sensibles, ofertas irreales. **Las señales del LLM se descartan si su cita no existe textualmente en el mensaje.** |
| `identity_verifier` | `lookup_domain` (RDAP) | Correo gratuito en nombre de una empresa, dominio que no coincide con el sitio, dominios parecidos a marcas (Levenshtein), suplantación ("dice ser de Mercado Libre pero..."), antigüedad del dominio, ATS reconocidos como señal positiva. |
| `repo_inspector` | `inspect_repository` (GitHub API sin clonar) + LLM (`RepoAssessment`) | `.vscode/tasks.json` con `runOn: folderOpen`, `curl \| sh`, `node` sobre `.woff2`, scripts `postinstall`, typosquatting, dependencias por URL, `eval(atob(...))`, `_0x…`, base64 extensos, código escondido tras espacios, `child_process`, rutas de wallets/navegador, hosts de payloads (npoint, jsonkeeper, pastebin, IP:puerto), reputación (cuenta nueva, 1 repo, 1 commit). En proyectos consolidados (2+ años, 1000+ estrellas y 100+ commits) baja la severidad del tooling común, nunca la de las señales graves. |
| `threat_intel` | `search_knowledge_base` (RAG híbrido) | Contrasta la evidencia con la base de conocimiento y marca coincidencias con campañas documentadas. Devuelve referencias con fuentes. |
| `report_writer` | LLM (`ReportDraft`) | Redacta resumen, recomendaciones y próximos pasos seguros. **El puntaje y el nivel de riesgo los calcula código determinista** (`agents/scoring.py`), no el LLM. |

---

## Cómo cumple la consigna

| Requisito | Implementación |
|---|---|
| 1. Integración en una estructura unificada | Paquete `src/recruiter_shield` con capas `api/`, `agents/`, `rag/`, `tools/` y composition root en `runtime.py`. |
| 2. Todo asíncrono | LLM y embeddings con `ainvoke`/`aembed_*`, `AsyncQdrantClient`, `httpx.AsyncClient`, `redis.asyncio`, `AsyncPostgresSaver` sobre `psycopg_pool.AsyncConnectionPool`. El trabajo de CPU (BM25, lectura de fixtures) va a `asyncio.to_thread`. Sin `requests`. |
| 3. Checkpointer | `AsyncPostgresSaver` (Docker), `AsyncSqliteSaver` o memoria por `CHECKPOINTER`. Cada caso es un `thread_id`; `POST /v1/analyses/{id}/messages` continúa la conversación. Test: `test_conversation_survives_restart`. |
| 4. Validación Pydantic | Request/response de la API (`extra="forbid"`, validadores de email, repo y URL; todos los campos opcionales con la regla "al menos un dato"), salidas estructuradas del LLM, `args_schema` de las tools, `Finding`/`Verdict` validados en cada nodo, `pydantic-settings` para la configuración. |
| 5. Observabilidad (≥5 pruebas) | Phoenix + OpenInference. `./run.sh scenarios` corre **9 escenarios** (uno con 2 turnos y dos con PDF) que quedan como trazas y sesiones en Phoenix. |
| 6. README con diagrama del grafo | Este documento + `docs/graph.mmd` generado desde el grafo real. |
| 7. Despliegue en un comando | `./run.sh` (Docker Compose: API, Postgres, Redis, Qdrant, Phoenix). |
| Sin hard-coding | Modelos, colección, endpoints, límites y flags en variables de entorno (`.env.example`). |

---

## Puesta en marcha

Requisitos: Docker (con Compose v2), `curl` y una API key de OpenAI (o Anthropic, ver abajo).

```bash
git clone <este repo> && cd fake-recruiters-detector-IA
./run.sh            # la primera vez crea .env: completá OPENAI_API_KEY y volvé a correrlo
```

Cuando termina:

- **Interfaz web:** http://localhost:8000/ (formulario completo, subida de PDF, avance de los agentes en vivo, seguimiento de casos)
- **Swagger / OpenAPI:** http://localhost:8000/docs
- **Phoenix (trazas):** http://localhost:6006
- **Qdrant dashboard:** http://localhost:6333/dashboard

Al arrancar, la API ingesta automáticamente `knowledge_base/` en Qdrant (de forma idempotente: solo
re-embebe lo que cambió).

Otros comandos: `./run.sh scenarios | restart | test | logs | down`.

**Usar Anthropic en vez de OpenAI:** `LLM_MODEL=anthropic:claude-sonnet-4-5` y `ANTHROPIC_API_KEY=...`
(la imagen ya incluye `langchain-anthropic`). Los embeddings siguen configurándose con `EMBEDDINGS_MODEL`.

### Desarrollo sin Docker

```bash
uv venv -p 3.12 && source .venv/bin/activate
uv pip install -e ".[dev]"
python -m pytest -q          # 37 tests, sin red ni LLM (fakes deterministas)
CHECKPOINTER=sqlite uvicorn recruiter_shield.api.main:app_factory --factory --reload
```

---

## Uso de la API

Todos los campos son opcionales: mandá **al menos uno** entre `message`, `document_url` (link de Google
Docs/Drive/Slides, un PDF o una página con la búsqueda) y `repo_url`, o subí un PDF. Los datos del contacto
(email, empresa, sitio, perfil) suman evidencia si los tenés, pero no hacen falta.

**Solo con el link a la búsqueda**

```bash
curl -s localhost:8000/v1/analyses -H 'Content-Type: application/json' \
  -d '{"document_url": "https://docs.google.com/document/d/<id>/edit"}' | jq .verdict.summary
```

> El documento de Google tiene que estar compartido como "Cualquier persona con el enlace". Si no, la API
> lo informa en `documents[].error` y sugiere subir el PDF.

**Subiendo un PDF** (desde Swagger: `POST /v1/analyses/upload` → "Try it out" → elegí el archivo)

```bash
curl -s localhost:8000/v1/analyses/upload -F file=@busqueda.pdf | jq '.verdict | {risk_level, summary}'
# opcionalmente: -F message="..." -F thread_id=<id para sumarlo a un caso existente>
```

**Con todos los datos que tengas**

```bash
curl -s localhost:8000/v1/analyses -H 'Content-Type: application/json' -d '{
  "message": "Hi! Please clone our repo, run npm install and open it in VS Code before tomorrow.",
  "sender_email": "alex.defilabs@gmail.com",
  "claimed_company": "DeFi Labs",
  "repo_url": "https://github.com/<owner>/<repo>",
  "channel": "linkedin"
}' | jq '.verdict | {risk_level, risk_score, summary, red_flags: [.red_flags[].title]}'
```

Respuesta (abreviada):

```json
{
  "thread_id": "3f9c1a7e5b2d4c80",
  "verdict": {
    "risk_level": "critical",
    "risk_score": 100,
    "summary": "…",
    "red_flags": [{"category": "repo_auto_execution", "title": "Tarea de VS Code que se ejecuta sola…",
                   "evidence": "runOn: folderOpen → node public/fonts/fa-solid-400.woff2",
                   "severity": "critical", "source": "repo_inspector", "location": ".vscode/tasks.json"}],
    "recommendations": ["…"],
    "safe_next_steps": ["…"],
    "references": [{"doc_id": "vscode-tasks-folderopen", "title": "…", "score": 0.5, "url": "…"}],
    "agents_run": ["message_analyst", "identity_verifier", "repo_inspector", "threat_intel"]
  },
  "findings": ["…"],
  "steps": ["supervisor → message_analyst: …", "message_analyst: …", "…"]
}
```

| Método | Ruta | Descripción |
|---|---|---|
| `POST` | `/v1/analyses` | Nuevo caso (o continuación si mandás `thread_id`) |
| `POST` | `/v1/analyses/upload` | Formulario multipart con PDF (y cualquier campo opcional); con `thread_id` se suma a un caso |
| `POST` | `/v1/analyses/stream` | Igual, pero emite eventos SSE (`thread`, `node` por cada agente, `result`) |
| `POST` | `/v1/analyses/{thread_id}/messages` | Agrega un mensaje nuevo al caso (p. ej. la respuesta del reclutador) |
| `GET` | `/v1/analyses/{thread_id}` | Estado persistido del caso |
| `GET` | `/health` | Estado de los componentes (caché, KB, checkpointer) |

Si definís `API_KEY`, todos los endpoints `/v1/*` exigen el header `X-API-Key`.

---

## Escenarios de prueba y trazas

```bash
./run.sh scenarios
```

| # | Escenario | Esperado |
|---|---|---|
| 1 | Reclutador legítimo: dominio corporativo que coincide con el sitio | low |
| 2 | Contagious Interview: Web3, Telegram, repo con `tasks.json` + `postinstall` + JS disfrazado de fuente | critical |
| 3 | Tareas pagas con depósito en USDT por WhatsApp | high |
| 4 | Robo de identidad: suplanta a Mercado Libre, pide DNI, selfie, CBU y clave fiscal | high |
| 5 | **Dos turnos**: arranca inocente (low) y en el segundo mensaje manda el repo (critical) | critical |
| 6 | ClickFix: "pegá este comando para arreglar la cámara" | critical |
| 7 | Take-home legítimo con repo limpio | low |
| 8 | **Solo un PDF** con la búsqueda: Telegram, cobro en USDT, "cloná y corré npm install", DNI y CBU en el onboarding | high |
| 9 | **Solo un PDF** de una búsqueda legítima (etapas claras, CoderPad, ATS) | low |

Los escenarios 2, 5 y 7 usan **fixtures inertes** en `samples/repos/` (`local://…`, habilitado con
`ALLOW_LOCAL_REPOS=true`) que imitan la *estructura* de un repo malicioso sin ningún payload funcional.

**Qué mirar en Phoenix** (http://localhost:6006 → proyecto `recruiter-shield`):

- **Traces:** una traza por request con el árbol `recruiter_shield → intake → supervisor → message_analyst → …`.
  Cada llamada al LLM muestra prompt, salida estructurada, latencia y tokens; cada tool (`inspect_repository`,
  `lookup_domain`, `search_knowledge_base`) muestra input validado y output.
- **Sin login:** el compose define `PHOENIX_ENABLE_AUTH=false` (desde Phoenix 21 la imagen activa auth por defecto).
  Si alguna vez ves la pantalla de login, el usuario por defecto es `admin@localhost` / `admin`.
- **Sessions:** los turnos de un mismo caso se agrupan por `session.id = thread_id` (ver escenario 5).

### Comprobar la persistencia

```bash
./run.sh scenarios --only 5            # anotá el thread_id
./run.sh restart                       # reinicia solo la API
curl -s localhost:8000/v1/analyses/<thread_id> | jq '{turns, risk: .verdict.risk_level}'
```

---

## Seguridad y publicación

El sitio está preparado para exponerse en Internet: rate limiting por IP y tope diario (protege el gasto
del LLM), IDs de caso de 128 bits generados solo por el servidor, protección SSRF con verificación de la IP
real del socket, límites de tamaño y de páginas para PDFs, CSP y headers de seguridad en la interfaz web, y
servicios internos (Qdrant, Phoenix, Postgres, Redis) escuchando solo en `127.0.0.1`.

Para producción: `./run.sh prod` levanta todo detrás de **Caddy con HTTPS automático** para el dominio de
`DOMAIN`. La guía completa (hosting gratis o económico, DNS, firewall, operación) está en
[`docs/DEPLOY.md`](docs/DEPLOY.md).

---

## Decisiones de diseño

- **Evidencia antes que opinión.** Las reglas deterministas aportan evidencia verificable (archivo, línea,
  fragmento); el LLM interpreta y redacta. Las señales del LLM sin cita textual se descartan
  (`is_grounded`), lo que reduce las alucinaciones.
- **Puntaje determinista y explicable.** Pesos por severidad × confianza, señales positivas que restan y
  pisos de escalamiento (p. ej. "pide ejecutar código" + "repo con ejecución automática" ⇒ ≥ 92).
- **Degradación elegante.** Si el LLM falla, el sistema responde igual (ruteo determinista + plantilla de
  veredicto). Si Qdrant no está, arranca sin RAG y lo informa en `/health`. Si Redis no está, usa caché en memoria.
- **Documentos seguros.** De los PDF solo se extrae texto y links (nunca se ejecutan); los links se descargan
  validando cada redirección contra IPs privadas (SSRF), con tamaño máximo y solo tipos soportados.
- **Seguridad.** Nunca se clona ni se ejecuta código: se leen archivos por HTTP con límites de tamaño y
  cantidad. Los fixtures locales están protegidos contra path traversal y deshabilitados por defecto.
- **Estado serializable.** El estado del grafo guarda dicts y mensajes de LangChain, de modo que el
  Checkpointer de Postgres lo persiste sin depender de clases propias.

---

## Estructura del repositorio

```
├── run.sh                    # despliegue en un comando
├── docker-compose.yml        # API + Postgres + Redis + Qdrant + Phoenix (puertos solo en localhost)
├── docker-compose.prod.yml   # producción: Caddy con HTTPS + modo seguro de la API
├── deploy/Caddyfile          # proxy reverso y certificados para $DOMAIN
├── Dockerfile
├── .env.example              # toda la configuración
├── knowledge_base/           # base de conocimiento del RAG (markdown + frontmatter con fuentes)
├── samples/repos/            # fixtures inertes para los escenarios
├── samples/documents/        # PDFs de ejemplo (ficticios) para los escenarios 8 y 9
├── scripts/
│   ├── run_scenarios.py      # 7 escenarios contra la API (genera trazas)
│   ├── ingest.py             # re-ingesta manual
│   └── export_graph.py       # exporta el grafo a Mermaid
├── docs/graph.mmd
├── src/recruiter_shield/
│   ├── api/main.py           # FastAPI
│   ├── agents/               # grafo, nodos, prompts, scoring, estado
│   ├── rag/                  # store híbrido Qdrant + ingesta
│   ├── tools/                # señales de texto, documentos (PDF/Google), identidad/RDAP, repos, registry de tools
│   ├── runtime.py            # composition root + servicio de casos
│   ├── checkpointer.py       # Postgres / SQLite / memoria
│   ├── observability.py      # logging + Phoenix
│   ├── security.py           # rate limiting, headers de seguridad, límite de tamaño
│   ├── cache.py, llm.py, config.py, schemas.py
└── tests/                    # tools, grafo (incluye persistencia y fallback sin LLM), API, RAG
```

---

## Limitaciones y próximos pasos

- Análisis de repos solo para GitHub (GitLab/Bitbucket se detectan en el mensaje pero no se inspeccionan).
- La verificación de perfiles de LinkedIn es superficial: no hay API pública para validar antigüedad o conexiones.
- La base de conocimiento es curada a mano; un siguiente paso es alimentarla con feeds de inteligencia
  (OSV, avisos de seguridad, listas de paquetes maliciosos).
- Posible extensión: plugin de navegador o bot de Slack/Telegram que consuma la API.

## Aviso

Herramienta de apoyo: no reemplaza la verificación por canales oficiales de la empresa ni el criterio
de un equipo de seguridad. Las referencias de la base de conocimiento incluyen sus fuentes públicas.
