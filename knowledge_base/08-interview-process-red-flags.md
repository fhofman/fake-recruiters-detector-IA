---
id: interview-process-red-flags
title: Señales de alerta en el proceso de entrevista
category: social_engineering
tactics: [urgency, coding_assessment, fake_meeting_software, clickfix]
severity: medium
sources:
  - https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews
---

# Señales

- Te piden correr un proyecto en tu máquina (no en una plataforma web de evaluación) como
  primera o segunda etapa.
- Te piden "solo revisar el código y hacerlo andar" o "arreglar un error que no levanta".
- Plazos muy cortos: "tenés 30 minutos", "antes de la llamada de mañana".
- Te mandan un ZIP, un repo privado con invitación o un link a Bitbucket/GitLab para clonar.
- Te piden abrirlo específicamente en VS Code o Cursor.
- Durante la videollamada aparece un "error de cámara o micrófono" y te piden pegar un comando
  en la terminal para arreglarlo (variante "ClickFix" / "ClickFake").
- Te piden instalar un software de videollamada poco conocido o una "actualización" de Zoom/Teams
  desde un link que no es el oficial.
- El entrevistador evita responder preguntas concretas sobre el equipo, el producto o el contrato.

# Contraste con procesos legítimos

Los procesos legítimos suelen usar plataformas de evaluación en el navegador (CoderPad,
HackerRank, Codility) o repos públicos donde el candidato crea su propio proyecto desde cero,
y no exigen ejecutar código de terceros con permisos de la máquina personal.
