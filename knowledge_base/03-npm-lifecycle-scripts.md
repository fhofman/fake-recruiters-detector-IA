---
id: npm-lifecycle-scripts
title: Scripts de ciclo de vida de npm y dependencias maliciosas
category: malware_delivery
tactics: [npm_install, supply_chain, typosquatting]
severity: high
sources:
  - https://docs.npmjs.com/cli/using-npm/scripts
  - https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/
  - https://dti.domaintools.com/securitysnacks/dprk-contagious-interview-developer-workflow-compromise
---

# Qué es

npm ejecuta automáticamente los scripts `preinstall`, `install`, `postinstall` y `prepare`
durante `npm install`. Un repositorio o paquete malicioso solo necesita que la víctima
instale dependencias para ejecutar código.

# Indicadores

- `package.json` con `preinstall` / `postinstall` / `prepare` que ejecutan `node algo.js`,
  `curl`, `wget`, `bash`, `powershell` o archivos fuera de lugar.
- Script `start` o `dev` que, además de levantar la app, ejecuta un archivo auxiliar raro.
- Dependencias con nombres casi iguales a paquetes populares (typosquatting): letras cambiadas,
  guiones extra, sufijos como `-utils`, `-auth`, `-config`.
- Dependencias apuntando a URLs, tarballs o repositorios git en lugar de versiones del registro.
- Paquetes poco conocidos relacionados con JWT, logging, validación o manejo de errores
  (por ejemplo, casos documentados como `jsonwebauth`).
- Código que descarga configuración o código desde servicios JSON / paste (jsonkeeper.com,
  jsonsilo.com, api.npoint.io, pastebin.com) o desde IPs con puertos no estándar.

# Mitigación

- Instalar con `npm install --ignore-scripts` (o `npm ci --ignore-scripts`) en un entorno aislado.
- Revisar `package.json` y el lockfile antes de instalar.
- Usar herramientas de análisis de paquetes (Socket, npm audit, OSV) antes de ejecutar.
