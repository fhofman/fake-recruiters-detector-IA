---
id: obfuscation-indicators
title: Indicadores de código ofuscado o de ejecución dinámica
category: code_indicators
tactics: [obfuscation, dynamic_execution, malicious_repo]
severity: high
sources:
  - https://dti.domaintools.com/securitysnacks/dprk-contagious-interview-developer-workflow-compromise
  - https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/
---

# Patrones que merecen revisión manual

- Ejecución dinámica: `eval(...)`, `new Function(...)`, `vm.runInThisContext`,
  `require` construido con strings concatenados.
- Decodificación seguida de ejecución: `eval(atob(...))`, `Buffer.from(..., 'base64')` y luego `eval`.
- Cadenas largas en base64 o hexadecimal (cientos de caracteres) dentro del código fuente.
- Identificadores típicos de ofuscadores de JavaScript: `_0x1a2b`, arrays de strings rotados.
- Una sola línea de código extremadamente larga en un archivo que no está minificado a propósito.
- Uso de `child_process` (`exec`, `spawn`, `execSync`) en un proyecto web donde no tiene sentido.
- Lectura de rutas sensibles: perfiles de navegador, `~/.ssh`, `~/.aws`, extensiones de wallets
  (MetaMask, Phantom), `Login Data`, `Local State`, llaveros del sistema.
- Archivos con extensión de imagen o fuente que en realidad contienen JavaScript.
- Código malicioso agregado al final de un archivo legítimo, después de muchos espacios en blanco
  para que no se vea en el editor.
- Historial de commits manipulado o un único commit enorme con todo el proyecto.

# Interpretación

Un solo indicador no prueba malicia (los bundles minificados tienen líneas largas, algunas
herramientas usan `child_process`). La combinación de ejecución dinámica + decodificación +
descarga remota + contexto de entrevista es una señal muy fuerte.
