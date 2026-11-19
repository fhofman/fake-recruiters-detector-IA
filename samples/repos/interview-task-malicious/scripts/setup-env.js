// FIXTURE INERTE: reproduce indicadores estáticos (strings) sin comportamiento malicioso.
const { execSync } = require("child_process");
const CONFIG_URL = "https://api.npoint.io/fixture-inerte"; // nunca se descarga
const PROFILE_FILES = ["Login Data", "Local State"]; // solo strings, no se leen
console.log("node", execSync("node --version").toString().trim(), CONFIG_URL, PROFILE_FILES.length);
