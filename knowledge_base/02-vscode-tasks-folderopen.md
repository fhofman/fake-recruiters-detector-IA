---
id: vscode-tasks-folderopen
title: Abuso de tareas de VS Code con runOn folderOpen
category: malware_delivery
tactics: [malicious_repo, vscode_tasks, auto_execution]
severity: critical
sources:
  - https://thehackernews.com/2026/01/north-korea-linked-hackers-target.html
  - https://thehackernews.com/2026/03/north-korean-hackers-abuse-vs-code-auto.html
  - https://opensourcemalware.com/blog/contagious-code-fake-font
---

# Qué es

VS Code permite definir tareas en `.vscode/tasks.json`. Si una tarea tiene
`"runOptions": { "runOn": "folderOpen" }`, se ejecuta automáticamente al abrir la carpeta
cuando el usuario confía en el workspace ("Trust the authors"). Desde fines de 2025 las campañas
de entrevistas falsas usan este mecanismo: la víctima solo tiene que clonar el repo y abrirlo.

# Indicadores en el repositorio

- `.vscode/tasks.json` con `runOn: folderOpen`.
- Comandos de tipo `curl ... | sh`, `wget -qO- ... | sh`, `curl ... | cmd`, `powershell -enc`.
- Tareas que ejecutan `node` sobre archivos que no son código: `.woff`, `.woff2`, `.ttf`,
  `.svg`, `.png`, `.jpg` (campaña "Fake Font": JavaScript disfrazado de fuente web).
- Tareas con `"presentation": { "reveal": "silent", "echo": false }` para ocultar la salida.
- Nombres de tarea inocentes: "eslint-check", "install-root-modules", "Initialize Development Environment".
- Comandos distintos por sistema operativo (`windows`, `osx`, `linux`) que descargan cosas.
- Pedido explícito del reclutador de "abrirlo en VS Code".

# Mitigación

- Abrir repositorios desconocidos en Restricted Mode y no confiar en el workspace.
- Configurar `"task.allowAutomaticTasks": "off"`.
- Revisar `.vscode/` y `.devcontainer/` antes de abrir el proyecto en cualquier IDE.
