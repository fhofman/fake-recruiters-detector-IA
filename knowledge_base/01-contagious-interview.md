---
id: contagious-interview
title: Contagious Interview (DPRK) — entrevistas falsas para desarrolladores
category: malware_delivery
tactics: [fake_recruiter, coding_assessment, malicious_repo, npm_install]
severity: critical
sources:
  - https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/
  - https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews
  - https://attack.mitre.org/groups/G1052/
---

# Qué es

Contagious Interview (MITRE ATT&CK G1052, también rastreado como WaterPlum, Famous Chollima,
Void Dokkaebi o PurpleBravo) es una operación atribuida a actores vinculados a Corea del Norte
que se hacen pasar por empleadores o reclutadores para infectar a desarrolladores. La actividad
se documenta al menos desde fines de 2022 / 2023 y sigue activa en 2026.

# Cadena de ataque típica

1. Contacto de un "reclutador" por LinkedIn, Upwork, Freelancer, Telegram, Discord o email,
   muchas veces suplantando a empresas conocidas o startups cripto/Web3.
2. Charla técnica creíble, a veces con varias rondas y seguimiento.
3. Se pide una "prueba técnica", "code review" o "arreglar un bug" en un repositorio de GitHub,
   GitLab o Bitbucket, o instalar un paquete npm.
4. Al ejecutar `npm install`, `npm start` o simplemente abrir el proyecto en VS Code, corre un
   loader en JavaScript (BeaverTail, OtterCookie y variantes).
5. El loader roba credenciales del navegador, wallets cripto y datos del sistema, y descarga una
   segunda etapa (por ejemplo, el backdoor en Python InvisibleFerret, o GolangGhost / PyLangGhost).

# Indicadores frecuentes

- El repositorio vive en una cuenta de GitHub nueva o con un único repositorio sin actualizaciones.
- Proyectos tipo e-commerce, dashboard, juego o dApp en React / Next.js / Node con poca historia de commits.
- Código malicioso escondido en archivos de configuración, middlewares de manejo de errores
  (`errorHandler.js`), archivos de fuentes o imágenes, scripts de npm o `.vscode/tasks.json`.
- Payloads descargados desde servicios de almacenamiento JSON o pastes (jsonkeeper, jsonsilo,
  npoint.io, pastebin) o subdominios de vercel.app.
- Presión para correr el proyecto localmente "antes de la próxima entrevista".

# Objetivo

Robar credenciales, cookies de sesión, claves SSH, tokens de nube y wallets; obtener acceso
persistente a la máquina del desarrollador y, a través de ella, a la empresa donde trabaja.

# Recomendación

Nunca ejecutar código de un repositorio enviado por un reclutador en la primera etapa de un
proceso, menos aún si el contacto es reciente. Si hay que revisarlo, hacerlo en modo lectura
o en una máquina virtual descartable sin credenciales.
