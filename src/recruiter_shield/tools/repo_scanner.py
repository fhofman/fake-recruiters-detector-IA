"""Análisis estático de un RepoSnapshot. Reglas deterministas y explicables, sin ejecutar código."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import PurePosixPath

from recruiter_shield.schemas import Finding, Severity
from recruiter_shield.tools.repo_source import DISGUISE_EXT, RepoMeta, RepoSnapshot
from recruiter_shield.tools.similarity import closest

ESTABLISHED_MIN_DAYS = 2 * 365
ESTABLISHED_MIN_STARS = 1000
ESTABLISHED_MIN_COMMITS = 100
LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
BENIGN_SCRIPT_RE = re.compile(
    r"^(husky( install)?|patch-package( [\w./=@ -]+)?|node-gyp rebuild|prisma generate|ngcc|electron-builder install-app-deps"
    r"|is-ci \|\| husky( install)?|npx husky( install)?|svelte-kit sync|nuxt prepare|tsc|npm run build)$"
)
KNOWN_BAD_PACKAGES = {"jsonwebauth"}  # documentado en campañas Contagious Interview
POPULAR_PACKAGES = (
    "react",
    "react-dom",
    "next",
    "express",
    "axios",
    "lodash",
    "dotenv",
    "jsonwebtoken",
    "mongoose",
    "webpack",
    "vite",
    "typescript",
    "eslint",
    "prettier",
    "chalk",
    "commander",
    "moment",
    "dayjs",
    "bcrypt",
    "bcryptjs",
    "cors",
    "body-parser",
    "nodemon",
    "socket.io",
    "ethers",
    "web3",
    "redux",
    "tailwindcss",
    "postcss",
    "jest",
    "mocha",
    "uuid",
    "validator",
    "winston",
    "morgan",
    "helmet",
    "multer",
    "sequelize",
    "pg",
    "mysql2",
    "redis",
    "zod",
    "yup",
    "formik",
    "styled-components",
)
REMOTE_EXEC_RE = re.compile(
    r"(curl|wget)\b[^\n|]{0,200}\|\s*(ba|z)?sh\b|(curl|wget)\b[^\n|]{0,200}\|\s*cmd\b"
    r"|powershell[^\n]{0,40}-(enc|e|encodedcommand)\b|iex\s*\(|Invoke-Expression",
    re.I,
)
# Las IP locales y privadas (127.x, 10.x, 192.168.x…) son servidores de desarrollo: no pueden alojar un payload remoto
PAYLOAD_HOST_RE = re.compile(
    r"(jsonkeeper\.com|jsonsilo\.com|api\.npoint\.io|npoint\.io|pastebin\.com/raw|paste\.ee|hastebin"
    r"|[\w-]+\.vercel\.app/api"
    r"|https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})",
    re.I,
)
DYNAMIC_EXEC_RE = re.compile(
    r"eval\s*\(\s*(atob|Buffer\.from|decodeURIComponent|String\.fromCharCode)|new\s+Function\s*\("
    r"|Function\s*\(\s*['\"]require|vm\.runIn(This|New)Context|eval\s*\(\s*\w+\s*\)",
)
CHILD_PROCESS_RE = re.compile(
    r"require\(\s*['\"](node:)?child_process['\"]\s*\)|from\s+['\"](node:)?child_process['\"]"
)
OBFUSCATED_ID_RE = re.compile(r"_0x[0-9a-f]{4,6}", re.I)
BASE64_BLOB_RE = re.compile(r"['\"`]([A-Za-z0-9+/]{200,}={0,2})['\"`]")
# "Cookies", "Login Data" y "Local State" son archivos del perfil de Chrome, pero también palabras comunes en
# código web (signedCookies, "// Local State" en React): solo cuentan si aparecen como parte de una ruta.
SENSITIVE_RE = re.compile(
    r"([/\\'\"`](?:Login Data|Local State)\b"
    r"|(?:Default|Network|User Data|Profile \d+)(?:[/\\]+|['\"`]\s*,\s*['\"`])Cookies\b"
    r"|\bjoin\([^)]*['\"`]Cookies['\"`]|\bcookies\.sqlite\b|\.ssh/|id_rsa|\.aws/credentials|Keychain|keychain-db"
    r"|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|Exodus|Electrum|solana/id\.json)",
)
JS_HINT_RE = re.compile(r"\b(require\(|function\s*\(|const\s+\w+\s*=|=>|eval\(|module\.exports)")
WEB_FRONT_RE = re.compile(r"(^|/)(src/)?(components|pages|app|public|client)/")


def _f(
    category: str, title: str, evidence: str, severity: Severity, location: str | None, conf: float = 0.8
) -> Finding:
    return Finding(
        category=category,  # type: ignore[arg-type]
        title=title,
        evidence=evidence[:400],
        severity=severity,
        source="repo_inspector",
        confidence=conf,
        location=location,
    )


def _iter_lines(text: str) -> Iterator[tuple[int, str]]:
    yield from enumerate(text.splitlines(), 1)


def _short(line: str, start: int = 0, width: int = 160) -> str:
    s = max(0, start - 40)
    return line[s : s + width].strip()


def _strip_jsonc(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"(^|\s)//[^\n]*", r"\1", text)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def scan_vscode_tasks(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        data = json.loads(_strip_jsonc(text))
    except json.JSONDecodeError:
        data = None
    tasks = data.get("tasks", []) if isinstance(data, dict) else []
    if not tasks and "folderOpen" in text:  # JSON inválido pero con el trigger: igual se reporta
        tasks = [{"label": "?", "runOptions": {"runOn": "folderOpen"}, "command": text[:300]}]
    for task in tasks:
        if not isinstance(task, dict):
            continue
        run_on = (task.get("runOptions") or {}).get("runOn")
        commands = " ".join(
            str(x)
            for x in [task.get("command"), *(task.get("args") or [])]
            + [(task.get(os_) or {}).get("command") for os_ in ("windows", "linux", "osx")]
            if x
        )
        label = task.get("label", "?")
        if run_on == "folderOpen":
            out.append(
                _f(
                    "repo_auto_execution",
                    f"Tarea de VS Code que se ejecuta sola al abrir la carpeta ('{label}')",
                    f"runOn: folderOpen → {commands[:200]}",
                    Severity.CRITICAL,
                    path,
                    0.9,
                )
            )
            silent = (task.get("presentation") or {}).get("reveal") == "silent"
            if silent:
                out.append(
                    _f(
                        "repo_obfuscation",
                        "La tarea automática oculta su salida",
                        "presentation.reveal: silent",
                        Severity.HIGH,
                        path,
                        0.8,
                    )
                )
        if REMOTE_EXEC_RE.search(commands):
            out.append(
                _f(
                    "repo_remote_payload",
                    "Tarea que descarga y ejecuta código remoto",
                    commands[:200],
                    Severity.CRITICAL,
                    path,
                    0.95,
                )
            )
        if re.search(r"\bnode\b[^\n]*\.(woff2?|ttf|otf|svg|png|jpe?g|gif|ico)\b", commands, re.I):
            out.append(
                _f(
                    "repo_obfuscation",
                    "Tarea que ejecuta con Node un archivo con extensión de fuente/imagen",
                    commands[:200],
                    Severity.CRITICAL,
                    path,
                    0.95,
                )
            )
    return out


def scan_package_json(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError:
        return [_f("repo_obfuscation", "package.json inválido", text[:120], Severity.LOW, path, 0.4)]
    scripts = pkg.get("scripts") or {}
    for name in LIFECYCLE_SCRIPTS:
        cmd = scripts.get(name)
        if cmd and not BENIGN_SCRIPT_RE.match(cmd.strip()):
            sev = Severity.CRITICAL if REMOTE_EXEC_RE.search(cmd) else Severity.HIGH
            out.append(
                _f(
                    "repo_install_script",
                    f"Script '{name}' que se ejecuta automáticamente en npm install",
                    f'"{name}": "{cmd}"',
                    sev,
                    path,
                    0.85,
                )
            )
    for name in ("start", "dev", "test", "build"):
        cmd = scripts.get(name, "")
        if re.search(r"(&&|;|\|\|)\s*node\s+[\w./-]+", cmd) or REMOTE_EXEC_RE.search(cmd):
            out.append(
                _f(
                    "repo_install_script",
                    f"El script '{name}' encadena la ejecución de otro archivo",
                    f'"{name}": "{cmd}"',
                    Severity.MEDIUM,
                    path,
                    0.6,
                )
            )
    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    for dep, version in deps.items():
        v = str(version)
        if dep in KNOWN_BAD_PACKAGES:
            out.append(
                _f(
                    "known_campaign",
                    f"Dependencia asociada a campañas conocidas: {dep}",
                    f'"{dep}": "{v}"',
                    Severity.CRITICAL,
                    path,
                    0.9,
                )
            )
        elif v.startswith(("http:", "https:", "git+", "git:", "github:")) or (
            "/" in v and not v.startswith(("npm:", "workspace:", "file:"))
        ):
            out.append(
                _f(
                    "repo_install_script",
                    f"Dependencia instalada desde una URL o repo git: {dep}",
                    f'"{dep}": "{v}"',
                    Severity.MEDIUM,
                    path,
                    0.65,
                )
            )
        elif dep not in POPULAR_PACKAGES and (match := closest(dep, POPULAR_PACKAGES, max_distance=1)):
            out.append(
                _f(
                    "repo_install_script",
                    f"Posible typosquatting: '{dep}' se parece a '{match}'",
                    f'"{dep}": "{v}"',
                    Severity.HIGH,
                    path,
                    0.7,
                )
            )
    return out


def scan_source(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    suffix = PurePosixPath(path).suffix.lower()

    if suffix in DISGUISE_EXT and suffix != ".svg" and JS_HINT_RE.search(text):
        out.append(
            _f(
                "repo_obfuscation",
                f"Archivo con extensión {suffix} que en realidad contiene código",
                _short(text.strip().splitlines()[0] if text.strip() else ""),
                Severity.CRITICAL,
                path,
                0.9,
            )
        )

    obf_ids = len(OBFUSCATED_ID_RE.findall(text))
    if obf_ids >= 8:
        out.append(
            _f(
                "repo_obfuscation",
                "Identificadores típicos de ofuscadores de JavaScript (_0x…)",
                f"{obf_ids} ocurrencias de _0x…",
                Severity.HIGH,
                path,
                0.75,
            )
        )

    flagged: set[str] = set()

    def once(key: str, finding: Finding) -> None:
        if key not in flagged:
            flagged.add(key)
            out.append(finding)

    for n, line in _iter_lines(text):
        loc = f"{path}:{n}"
        if m := DYNAMIC_EXEC_RE.search(line):
            once(
                "dyn",
                _f(
                    "repo_obfuscation",
                    "Ejecución dinámica de código (eval / new Function)",
                    _short(line, m.start()),
                    Severity.HIGH,
                    loc,
                    0.75,
                ),
            )
        if m := REMOTE_EXEC_RE.search(line):
            once(
                "remote",
                _f(
                    "repo_remote_payload",
                    "Comando que descarga y ejecuta código remoto",
                    _short(line, m.start()),
                    Severity.CRITICAL,
                    loc,
                    0.9,
                ),
            )
        if m := PAYLOAD_HOST_RE.search(line):
            once(
                "host",
                _f(
                    "repo_remote_payload",
                    "Referencia a servicio usado para alojar payloads (JSON/paste/IP:puerto)",
                    _short(line, m.start()),
                    Severity.HIGH,
                    loc,
                    0.75,
                ),
            )
        if m := SENSITIVE_RE.search(line):
            once(
                "sens",
                _f(
                    "repo_sensitive_access",
                    "Acceso a rutas de credenciales, navegadores o wallets",
                    _short(line, m.start()),
                    Severity.CRITICAL,
                    loc,
                    0.8,
                ),
            )
        if m := BASE64_BLOB_RE.search(line):
            once(
                "b64",
                _f(
                    "repo_obfuscation",
                    "Cadena base64 extensa embebida en el código",
                    f"{len(m.group(1))} caracteres: {m.group(1)[:60]}…",
                    Severity.MEDIUM,
                    loc,
                    0.6,
                ),
            )
        if len(line) - len(line.lstrip(" \t")) > 150 and line.strip():
            once(
                "hidden",
                _f(
                    "repo_obfuscation",
                    "Código escondido después de cientos de espacios en blanco",
                    _short(line.strip()),
                    Severity.HIGH,
                    loc,
                    0.8,
                ),
            )
        if suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"} and (m := CHILD_PROCESS_RE.search(line)):
            sev = Severity.HIGH if WEB_FRONT_RE.search(path) else Severity.MEDIUM
            once(
                "cp",
                _f(
                    "repo_sensitive_access",
                    "Uso de child_process (ejecución de comandos del sistema)",
                    _short(line, m.start()),
                    sev,
                    loc,
                    0.55,
                ),
            )
    return out


def scan_reputation(snapshot: RepoSnapshot, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(UTC)
    meta = snapshot.meta
    out: list[Finding] = []
    if snapshot.url.startswith("local://") and meta.created_at is None:
        return out
    if meta.created_at and (age := (now - meta.created_at).days) < 30:
        out.append(
            _f(
                "repo_reputation",
                "Repositorio creado hace menos de 30 días",
                f"{age} días de antigüedad",
                Severity.LOW,
                None,
                0.6,
            )
        )
    if meta.owner_created_at and (age := (now - meta.owner_created_at).days) < 90:
        out.append(
            _f(
                "repo_reputation",
                "Cuenta dueña del repositorio muy nueva",
                f"cuenta creada hace {age} días",
                Severity.MEDIUM,
                None,
                0.65,
            )
        )
    if meta.owner_public_repos is not None and meta.owner_public_repos <= 2:
        out.append(
            _f(
                "repo_reputation",
                "La cuenta dueña tiene 1-2 repositorios públicos",
                f"{meta.owner_public_repos} repos públicos",
                Severity.LOW,
                None,
                0.5,
            )
        )
    if meta.commit_count is not None and meta.commit_count <= 3:
        out.append(
            _f(
                "repo_reputation",
                "Historia de commits mínima (proyecto subido de una vez)",
                f"{meta.commit_count} commits",
                Severity.LOW,
                None,
                0.5,
            )
        )
    return out


def is_established(meta: RepoMeta, now: datetime | None = None) -> bool:
    """Proyecto consolidado: exige antigüedad, estrellas Y commits a la vez (cada dato solo es fácil de inflar).

    Si falta algún dato (por ejemplo, GitHub no devolvió los commits) no se lo considera consolidado.
    """
    if meta.is_fork or meta.created_at is None or meta.commit_count is None:
        return False
    age = ((now or datetime.now(UTC)) - meta.created_at).days
    return (
        age >= ESTABLISHED_MIN_DAYS
        and meta.stars >= ESTABLISHED_MIN_STARS
        and meta.commit_count >= ESTABLISHED_MIN_COMMITS
    )


def moderate_by_reputation(findings: list[Finding]) -> list[Finding]:
    """Baja la severidad de señales que en un proyecto consolidado suelen ser tooling normal, sin ocultarlas.

    Un repo conocido también puede ser comprometido: no se toca nada de .vscode/ ni la ejecución automática, el
    acceso a credenciales, las dependencias de campañas conocidas ni el código disfrazado (críticos).
    """
    out: list[Finding] = []
    for f in findings:
        in_vscode = ".vscode/" in (f.location or "")
        tooling = f.category in {"repo_install_script", "repo_remote_payload"}
        minor = f.category in {"repo_obfuscation", "repo_sensitive_access"} and f.severity != Severity.CRITICAL
        if (tooling or minor) and not in_vscode:
            grave = f.severity in (Severity.CRITICAL, Severity.HIGH)
            f = f.model_copy(update={"severity": Severity.LOW if grave and tooling else Severity.INFO})
        out.append(f)
    return out


def scan_repository(snapshot: RepoSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    for path, text in snapshot.files.items():
        name = PurePosixPath(path).name
        if path.endswith(".vscode/tasks.json") or path == ".vscode/tasks.json":
            findings += scan_vscode_tasks(path, text)
        if name == "package.json":
            findings += scan_package_json(path, text)
        findings += scan_source(path, text)
    findings += scan_reputation(snapshot)
    # dedupe por (título, ubicación de archivo)
    unique: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.title, (f.location or "").split(":")[0])
        unique.setdefault(key, f)
    result = list(unique.values())
    if is_established(snapshot.meta):
        meta = snapshot.meta
        result = moderate_by_reputation(result)
        result.append(
            _f(
                "positive_signal",
                "Proyecto consolidado: varios años de historia, muchas estrellas y commits",
                f"{meta.full_name}: creado en {meta.created_at:%Y}, {meta.stars} estrellas, {meta.commit_count} commits",
                Severity.INFO,
                None,
                0.8,
            )
        )
    return result
