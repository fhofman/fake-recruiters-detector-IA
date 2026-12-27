# Publicar Recruiter Shield en Internet (fakerecruiter.xyz)

Guía para correr el sitio en un servidor propio con HTTPS. Todo el stack (API + interfaz web, Postgres,
Redis, Qdrant, Phoenix y Caddy) entra en **un VPS de 4 GB de RAM o más**.

## 1. Qué protege la configuración de producción

| Riesgo | Protección |
|---|---|
| Que alguien agote el saldo de tu API key de OpenAI con miles de análisis | Rate limiting por IP (`RATE_LIMIT_PER_IP_HOUR`, 20 por defecto) y tope diario global (`RATE_LIMIT_GLOBAL_DAY`, 500). Respuesta 429 con `Retry-After`. |
| Leer o escribir casos ajenos | Los IDs de caso los genera solo el servidor (128 bits). Un `thread_id` desconocido da 404 en lugar de crear un caso con un ID elegido por el cliente. |
| Qdrant (sin autenticación), Phoenix (con datos de los casos), Postgres y Redis expuestos | En `docker-compose.yml` todos los puertos escuchan solo en `127.0.0.1`. En producción, lo único público son los puertos 80/443 de Caddy. Phoenix se mira por túnel SSH. |
| SSRF: usar el lector de documentos para llegar a la red interna o al servicio de metadatos de la nube | Solo `http(s)`, se rechazan IPs privadas/locales antes de conectar **y** se verifica la IP real del socket antes de leer la respuesta (cubre DNS rebinding), en cada redirección. |
| Archivos gigantes o PDFs maliciosos | Caddy corta cuerpos de más de 12 MB; la API rechaza `Content-Length` mayores a `MAX_REQUEST_BYTES`; el PDF se procesa con tope de 50 páginas y 30 s, y un PDF roto da 422, nunca 500. |
| XSS en la interfaz web (el contenido analizado viene del estafador) | La UI escapa todo lo que inserta en el HTML y la API agrega CSP estricta (`script-src 'self'`, `frame-ancestors 'none'`), `nosniff`, `X-Frame-Options` y `Referrer-Policy`. |
| Falsificar la IP para esquivar el rate limiting | La IP se toma solo del `X-Forwarded-For` que reescribe Caddy (`TRUST_PROXY_HEADERS=true` únicamente en prod). |
| Filtrar detalles internos | En prod, `/health` no muestra mensajes de error; los fixtures `local://` quedan deshabilitados, salvo el repo inerte del ejemplo de la web. |
| Prompt injection en el mensaje, el PDF o el repo | El LLM no tiene tools ni acciones con efectos: las tools las llama el código. Las citas del LLM se verifican contra el texto y el puntaje de riesgo es determinista. |

Además: el contenedor corre como usuario sin privilegios, `.env` no está en git, `pip-audit` y `bandit` no
reportan problemas (29/11/2026).

## 2. Dónde hostearlo

| Opción | Costo | A favor | En contra |
|---|---|---|---|
| **Oracle Cloud Always Free** (VM ARM Ampere A1) | US$ 0 | Gratis de verdad: desde el 15/06/2026 la cuenta gratuita da 2 OCPU y 12 GB de RAM, de sobra para este stack. | Conseguir capacidad ARM puede requerir varios intentos; pide tarjeta para verificar identidad. Las imágenes tienen que ser multi-arquitectura (ver nota). |
| **VPS económico de 4 GB** (por ejemplo Hetzner CX23, 2 vCPU / 4 GB, €5,49/mes + IVA) | ~US$ 6–7/mes | Simple, estable, x86. | Hetzner tiene la línea barata con disponibilidad limitada para clientes nuevos desde mediados de 2026; si no está, cualquier VPS de 4 GB en ese rango sirve igual. |
| PaaS gratis (Render) + servicios gestionados (Qdrant Cloud, Neon, Upstash) | US$ 0 | Sin administrar un servidor. | El web service gratis de Render se apaga tras 15 min sin tráfico y tarda ~1 min en volver; no corre Phoenix; más piezas para configurar. Solo para demos. |

**Recomendación:** Oracle Always Free si querés costo cero; un VPS de ~US$ 6/mes si preferís no pelear con la
disponibilidad. En los dos casos se usa exactamente esta guía.

> Nota ARM (Oracle): `python:3.12-slim`, `postgres`, `redis`, `qdrant` y `caddy` publican imágenes arm64. Si la
> imagen de Phoenix no levantara en ARM, poné `TRACING_ENABLED=false` y comentá el servicio `phoenix`.

**Costo del LLM:** según las trazas de Phoenix, un análisis cuesta menos de 1 centavo de dólar con
`gpt-4.1-mini`. Con el tope de 500 análisis por día, el peor caso queda acotado. Igual, configurá un **límite
de gasto mensual** en el panel de OpenAI para la API key que uses en el servidor (y usá una key solo para esto).

## 3. Pasos

### 3.1 Servidor

```bash
# En el servidor (Ubuntu 24.04), como usuario con sudo
sudo apt update && sudo apt install -y git curl ufw
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker

# Firewall: solo SSH y web
sudo ufw allow OpenSSH && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && sudo ufw allow 443/udp
sudo ufw enable
```

En Oracle Cloud además hay que abrir los puertos 80 y 443 en la *Security List* de la VCN (ingress
TCP 80/443 desde 0.0.0.0/0).

### 3.2 DNS de fakerecruiter.xyz

En el panel de tu registrador, creá:

| Tipo | Nombre | Valor |
|---|---|---|
| A | `@` | IP pública del servidor |
| A | `www` | IP pública del servidor |

Esperá a que propague (`dig +short fakerecruiter.xyz` tiene que devolver la IP). Caddy pide el certificado
HTTPS solo, la primera vez que arranca.

### 3.3 Aplicación

```bash
git clone https://github.com/fhofman/fake-recruiters-detector-IA.git
cd fake-recruiters-detector-IA
cp .env.example .env
nano .env    # completar como abajo
./run.sh prod
```

Valores mínimos en `.env`:

```dotenv
OPENAI_API_KEY=sk-...            # una key dedicada, con límite de gasto
DOMAIN=fakerecruiter.xyz
POSTGRES_PASSWORD=...            # openssl rand -hex 16
GITHUB_TOKEN=github_pat_...      # fine-grained, sin permisos extra (solo lectura pública)
```

Listo: <https://fakerecruiter.xyz>.

### 3.4 Operación

- **Ver trazas de Phoenix** (no está expuesto): `ssh -L 6006:localhost:6006 usuario@servidor` y abrir
  <http://localhost:6006>.
- **Logs:** `docker compose -f docker-compose.yml -f docker-compose.prod.yml logs -f api caddy`.
- **Actualizar:** `git pull && ./run.sh prod`.
- **Backup de los casos:**
  `docker compose exec postgres pg_dump -U shield shield | gzip > backup-$(date +%F).sql.gz`.
- **Privacidad:** los casos guardan los mensajes que pega la gente. La web lo avisa debajo del
  formulario y en "Qué guardamos" (`web/index.html`): si cambiás qué se guarda o por cuánto tiempo, actualizá ese texto.
