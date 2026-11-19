---
id: safe-handling-guide
title: Cómo revisar una prueba técnica sospechosa sin comprometer tu máquina
category: mitigation
tactics: [mitigation, sandbox, verification]
severity: info
sources:
  - https://code.visualstudio.com/docs/editing/workspaces/workspace-trust
  - https://docs.npmjs.com/cli/commands/npm-install#ignore-scripts
---

# Pasos recomendados

1. No ejecutes nada. Leé el repositorio en la web (GitHub/GitLab) o con este detector.
2. Revisá primero `package.json` (scripts), `.vscode/`, `.devcontainer/`, `Makefile`,
   scripts de shell y archivos con extensiones raras.
3. Si tenés que correrlo, usá una VM o un contenedor descartable, sin claves SSH, sin
   sesiones de navegador, sin wallets y sin credenciales de la nube.
4. Abrí el proyecto en Restricted Mode y desactivá las tareas automáticas
   (`"task.allowAutomaticTasks": "off"`).
5. Instalá con `npm install --ignore-scripts` y revisá qué hubiera ejecutado.
6. Verificá al reclutador por un canal independiente: web oficial, email al dominio oficial,
   empleados reales de la empresa en LinkedIn.

# Si ya lo ejecutaste

- Desconectá la máquina de la red y no ingreses nuevas contraseñas en ella.
- Desde otro dispositivo, cambiá contraseñas, revocá sesiones, tokens (GitHub, npm, nube) y
  claves SSH; mové fondos de wallets cripto a wallets nuevas.
- Avisá al equipo de seguridad de tu empresa si la máquina tiene acceso corporativo.
- Reportá el perfil a la plataforma (LinkedIn, GitHub) y el repositorio a GitHub.
