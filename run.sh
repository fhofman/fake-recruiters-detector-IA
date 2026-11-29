#!/usr/bin/env bash
# Recruiter Shield — despliegue local en un solo comando.
#   ./run.sh            levanta todo (API, Postgres, Redis, Qdrant, Phoenix)
#   ./run.sh scenarios  corre los escenarios de prueba contra la API (genera trazas en Phoenix)
#   ./run.sh restart    reinicia solo la API (para comprobar la persistencia del Checkpointer)
#   ./run.sh test       corre los tests automáticos dentro del contenedor
#   ./run.sh logs       sigue los logs de la API
#   ./run.sh down       apaga todo (los datos quedan en volúmenes)
#   ./run.sh prod       producción en un servidor: HTTPS con Caddy para $DOMAIN (ver docs/DEPLOY.md)
set -euo pipefail
cd "$(dirname "$0")"

API_URL="http://localhost:8000"

need() { command -v "$1" >/dev/null 2>&1 || { echo "❌ Falta '$1'. Instalalo y volvé a intentar."; exit 1; }; }

wait_api() {
  printf "⏳ Esperando a la API"
  for _ in $(seq 1 90); do
    if curl -fsS "$API_URL/health" >/dev/null 2>&1; then echo " ✅"; return 0; fi
    printf "."; sleep 2
  done
  echo; echo "❌ La API no respondió. Revisá: docker compose logs api"; exit 1
}

ensure_env() {
  if [[ ! -f .env ]]; then
    cp .env.example .env
    echo "📝 Creé .env a partir de .env.example. Completá OPENAI_API_KEY (o el proveedor que uses) y volvé a correr ./run.sh"
    exit 1
  fi
  if grep -qE '^OPENAI_API_KEY=sk-\.\.\.$' .env && grep -qE '^LLM_MODEL=openai:' .env; then
    echo "⚠️  OPENAI_API_KEY sigue con el valor de ejemplo en .env"; exit 1
  fi
}

case "${1:-up}" in
  up)
    need docker; need curl; ensure_env
    docker compose up -d --build
    wait_api
    curl -fsS "$API_URL/health"; echo
    cat <<EOF

🛡️  Recruiter Shield está corriendo
   Interfaz web:   $API_URL/ui/
   API + Swagger:  $API_URL/docs
   Phoenix (trazas): http://localhost:6006
   Qdrant:          http://localhost:6333/dashboard

   Probá los escenarios:  ./run.sh scenarios
EOF
    ;;
  scenarios) wait_api; docker compose exec api python scripts/run_scenarios.py "${@:2}" ;;
  restart) docker compose restart api; wait_api ;;
  test) docker compose run --rm --no-deps -e CHECKPOINTER=memory api sh -c "pip install -q --user pytest pytest-asyncio && python -m pytest -q" ;;
  logs) docker compose logs -f api ;;
  down) docker compose -f docker-compose.yml -f docker-compose.prod.yml down 2>/dev/null || docker compose down ;;
  prod)
    need docker; ensure_env
    grep -qE '^DOMAIN=.+' .env || { echo "❌ Definí DOMAIN en .env (por ejemplo DOMAIN=fakerecruiter.xyz)"; exit 1; }
    if ! grep -qE '^POSTGRES_PASSWORD=.{12,}' .env; then
      echo "❌ Definí POSTGRES_PASSWORD en .env (12+ caracteres). Sugerencia: $(openssl rand -hex 16 2>/dev/null || echo 'una contraseña larga')"; exit 1
    fi
    docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
    wait_api
    echo "🌐 Publicado en https://$(grep -E '^DOMAIN=' .env | cut -d= -f2)  (Phoenix: ssh -L 6006:localhost:6006 <servidor>)"
    ;;
  *) echo "Uso: ./run.sh [up|scenarios|restart|test|logs|down|prod]"; exit 1 ;;
esac
