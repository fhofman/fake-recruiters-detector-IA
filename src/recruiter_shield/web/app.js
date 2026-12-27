/* Recruiter Shield — cliente web (vanilla JS, sin build). */
(() => {
  "use strict";

  // ------------------------------------------------------------------ constantes
  const AGENTS = {
    intake: "Recepción del caso",
    supervisor: "Supervisor",
    document_analyst: "Analista de documentos",
    message_analyst: "Analista de mensajes",
    identity_verifier: "Verificador de identidad",
    repo_inspector: "Inspector de repositorio",
    threat_intel: "Inteligencia de amenazas",
    report_writer: "Redactor del veredicto",
  };
  const LEVELS = {
    low: { label: "Riesgo bajo", title: "No vemos señales graves, pero verificá igual." },
    medium: { label: "Riesgo medio", title: "Hay señales que conviene aclarar antes de seguir." },
    high: { label: "Riesgo alto", title: "Tiene varias marcas de estafa. No avances sin verificar." },
    critical: { label: "Riesgo crítico", title: "Coincide con estafas conocidas. No ejecutes nada de lo que te mandaron." },
  };
  const SEVERITIES = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", info: "Info" };
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const CATEGORIES = {
    social_engineering: "Ingeniería social",
    urgency: "Urgencia",
    code_execution_request: "Pide ejecutar código",
    off_platform: "Fuera de plataforma",
    payment_request: "Pide dinero",
    personal_data_request: "Pide datos personales",
    impersonation: "Suplantación",
    identity: "Identidad",
    domain: "Dominio",
    repo_auto_execution: "Repo: autoejecución",
    repo_install_script: "Repo: script de instalación",
    repo_obfuscation: "Repo: código ofuscado",
    repo_remote_payload: "Repo: descarga remota",
    repo_sensitive_access: "Repo: acceso a datos sensibles",
    repo_reputation: "Repo: reputación",
    known_campaign: "Campaña conocida",
    document_threat: "Documento",
    positive_signal: "Señal positiva",
  };
  const FIELDS = ["message", "document_url", "repo_url", "sender_name", "sender_email", "claimed_company", "company_website", "profile_url"];
  const FOLLOWUP_FIELDS = ["message", "document_url", "repo_url", "sender_email"];
  const MAX_PDF = 10 * 1024 * 1024;

  const EXAMPLES = {
    contagious: {
      message:
        "Hi! I'm Alex, CTO at DeFi Labs, a fast-growing Web3 startup. We loved your profile. Salary is $12,000/month, fully remote. Next step is a quick technical assessment: please clone our repo, run npm install and open it in VS Code to fix the checkout bug. It should take 30 minutes, please complete it before tomorrow's call. Let's continue on Telegram: t.me/alex_defilabs",
      sender_name: "Alex Turner",
      sender_email: "alex.defilabs@gmail.com",
      claimed_company: "DeFi Labs",
      repo_url: "local://interview-task-malicious",
      channel: "linkedin",
    },
    legit: {
      message:
        "Hola, soy Laura, del equipo de Talent Acquisition de Globant. Vi tu perfil y creo que encajás en una búsqueda de Senior Python Engineer. La posición está publicada en nuestra web de careers y el proceso tiene una entrevista con RR.HH., una técnica en vivo en CoderPad y una con el equipo. ¿Te interesa coordinar una llamada esta semana?",
      sender_name: "Laura Gómez",
      sender_email: "laura.gomez@globant.com",
      claimed_company: "Globant",
      company_website: "https://www.globant.com",
      channel: "email",
    },
    tasks: {
      message:
        "Hola! Te contactamos de una agencia de marketing digital. Buscamos personas para trabajo remoto sin experiencia: calificás productos desde tu celular y ganás 300 USD por día. Para activar tu cuenta tenés que hacer un depósito inicial de 50 USDT que se devuelve con tu primer pago. Cupos limitados, confirmame hoy por WhatsApp.",
      channel: "whatsapp",
    },
    identity: {
      message:
        "Felicitaciones! Quedaste seleccionado para el puesto de Analista de Datos en Mercado Libre. Para completar el alta necesitamos hoy mismo: foto del DNI de frente y dorso, una selfie sosteniendo el DNI, tu CBU para el cobro del sueldo y tu clave fiscal para darte de alta como monotributista. Completá el formulario: https://forms.gle/ejemplo-alta",
      sender_email: "rrhh@mercadolibre-seleccion.com",
      claimed_company: "Mercado Libre",
      channel: "email",
    },
  };

  // ------------------------------------------------------------------ utilidades
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  const fmtSecs = (ms) => `${(ms / 1000).toFixed(1).replace(".", ",")} s`;
  const store = {
    get(k, d) { try { const v = localStorage.getItem(`rs.${k}`); return v === null ? d : JSON.parse(v); } catch { return d; } },
    set(k, v) { try { localStorage.setItem(`rs.${k}`, JSON.stringify(v)); } catch { /* sin storage */ } },
  };
  const settings = () => ({ apiKey: store.get("apiKey", ""), base: store.get("base", ""), stream: store.get("stream", true) });

  function apiBase() {
    const b = settings().base.trim().replace(/\/+$/, "");
    if (b) return b;
    return location.protocol.startsWith("http") ? location.origin : "http://localhost:8000";
  }
  function headers(extra = {}) {
    const h = { ...extra };
    const k = settings().apiKey;
    if (k) h["X-API-Key"] = k;
    return h;
  }

  class ApiError extends Error {
    constructor(message, status, fields = {}) { super(message); this.status = status; this.fields = fields; }
  }
  async function toApiError(res) {
    let body = null;
    try { body = await res.json(); } catch { /* respuesta sin JSON */ }
    const detail = body?.detail;
    const fields = {};
    let msg;
    if (Array.isArray(detail)) {
      const parts = detail.map((d) => {
        const m = String(d.msg || "Dato inválido").replace(/^Value error, /, "");
        const loc = (d.loc || []).filter((x) => x !== "body");
        const field = loc[loc.length - 1];
        if (typeof field === "string" && FIELDS.includes(field)) fields[field] = m;
        return m;
      });
      msg = [...new Set(parts)].join(" · ");
    } else if (typeof detail === "string") {
      msg = detail;
    }
    if (res.status === 401) msg = "La API pide una API key. Cargala en Ajustes y probá de nuevo.";
    if (res.status === 413) msg = msg || "El archivo es demasiado grande.";
    if (res.status >= 500) msg = msg || "La API tuvo un error interno. Revisá los logs del servidor.";
    return new ApiError(msg || `La API respondió ${res.status}.`, res.status, fields);
  }
  async function request(path, init = {}) {
    let res;
    try {
      res = await fetch(apiBase() + path, { ...init, headers: headers(init.headers) });
    } catch {
      throw new ApiError(`No se pudo conectar con la API en ${apiBase()}. ¿Está levantada?`, 0);
    }
    if (!res.ok) throw await toApiError(res);
    return res;
  }

  function toast(text) {
    const t = $("#toast");
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => (t.hidden = true), 2600);
  }

  // ------------------------------------------------------------------ estado
  const state = { threadId: null, file: null, last: null, busy: false, filter: "all" };
  const form = $("#case-form");

  // ------------------------------------------------------------------ health
  async function checkHealth() {
    const el = $("#health");
    try {
      const res = await fetch(apiBase() + "/health", { headers: headers() });
      const data = await res.json();
      el.className = "health ok";
      el.querySelector("span").textContent = `API ${data.version || "ok"}`;
      el.title = Object.entries(data.components || {}).map(([k, v]) => `${k}: ${v}`).join("\n");
    } catch {
      el.className = "health down";
      el.querySelector("span").textContent = "API sin conexión";
      el.title = `No responde ${apiBase()}/health`;
    }
  }

  // ------------------------------------------------------------------ formulario
  const msg = $("#f-message");
  msg.addEventListener("input", () => ($("#msg-count").textContent = msg.value.length.toLocaleString("es-AR")));

  function setFile(file) {
    const dz = $("#dropzone");
    if (file && !(file.type === "application/pdf" || /\.pdf$/i.test(file.name))) {
      showError("Solo aceptamos archivos PDF.");
      return;
    }
    if (file && file.size > MAX_PDF) {
      showError(`El PDF pesa ${fmtBytes(file.size)}; el máximo es 10 MB.`);
      return;
    }
    state.file = file || null;
    dz.classList.toggle("has-file", !!file);
    $(".dz-empty", dz).hidden = !!file;
    $(".dz-file", dz).hidden = !file;
    if (file) {
      $("#dz-name").textContent = file.name;
      $("#dz-size").textContent = `${fmtBytes(file.size)} · PDF`;
      hideError();
    } else {
      $("#f-file").value = "";
    }
  }
  const dz = $("#dropzone");
  dz.addEventListener("click", (e) => {
    if (e.target.closest("#dz-remove")) return;
    if (!state.file) $("#f-file").click();
  });
  dz.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && !state.file) { e.preventDefault(); $("#f-file").click(); }
  });
  $("#f-file").addEventListener("change", (e) => setFile(e.target.files[0]));
  $("#dz-remove").addEventListener("click", () => setFile(null));
  ["dragenter", "dragover"].forEach((ev) =>
    dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) =>
    dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("over"); }));
  dz.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) setFile(f); });

  function readForm() {
    const data = {};
    for (const f of FIELDS) {
      const v = (form.elements[f]?.value || "").trim();
      if (v) data[f] = v;
    }
    const ch = form.querySelector('input[name="channel"]:checked');
    if (ch) data.channel = ch.value;
    return data;
  }

  function clearFieldErrors() {
    $$(".field.invalid", form).forEach((f) => f.classList.remove("invalid"));
    $$(".field .err", form).forEach((e) => e.remove());
  }
  function fieldError(name, text) {
    const input = form.elements[name];
    const field = input?.closest(".field");
    if (!field) return;
    field.classList.add("invalid");
    const s = document.createElement("span");
    s.className = "err";
    s.textContent = text;
    field.appendChild(s);
    if (["sender_email", "sender_name", "claimed_company", "company_website", "profile_url"].includes(name)) $("#who").open = true;
  }
  function showError(text) { const e = $("#form-error"); e.textContent = text; e.hidden = false; }
  function hideError() { $("#form-error").hidden = true; }

  function validate(data) {
    const errs = {};
    if (data.sender_email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(data.sender_email)) errs.sender_email = "No parece un email válido.";
    if (data.document_url && !/^https?:\/\/[^\s/$.?#][^\s]*$/i.test(data.document_url)) errs.document_url = "Tiene que empezar con http:// o https://.";
    if (data.repo_url && !/^(https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/?(\.git)?|local:\/\/[\w.-]+)$/.test(data.repo_url))
      errs.repo_url = "Usá el formato https://github.com/usuario/repo.";
    const hasInput = data.message || data.document_url || data.repo_url || state.file || (state.threadId && data.sender_email);
    return { errs, hasInput };
  }

  function setBusy(on) {
    state.busy = on;
    const b = $("#btn-submit");
    b.disabled = on;
    b.classList.toggle("busy", on);
    $(".btn-label", b).textContent = on ? "Analizando…" : state.threadId ? "Agregar al caso" : "Analizar contacto";
  }

  function fillExample(key) {
    const ex = EXAMPLES[key];
    if (!ex) return;
    if (state.threadId) leaveCase();
    form.reset();
    setFile(null);
    for (const f of FIELDS) if (form.elements[f]) form.elements[f].value = ex[f] || "";
    const ch = form.querySelector(`input[name="channel"][value="${ex.channel}"]`);
    if (ch) ch.checked = true;
    msg.dispatchEvent(new Event("input"));
    clearFieldErrors();
    hideError();
    $("#who").open = true;
    toast("Ejemplo cargado. Tocá «Analizar contacto».");
    $("#btn-submit").focus({ preventScroll: true });
  }
  $$("[data-example]").forEach((b) => b.addEventListener("click", () => fillExample(b.dataset.example)));

  // ------------------------------------------------------------------ modo seguimiento
  function enterCase(threadId) {
    state.threadId = threadId;
    form.classList.add("following");
    $("#case-banner").hidden = false;
    $("#case-banner-id").textContent = threadId;
    $(".intake-head h1").textContent = "Seguí sumando al caso";
    $(".lede").innerHTML = "¿El reclutador respondió o te mandó algo nuevo? Agregalo y recalculamos el riesgo con <em>todo lo anterior</em>.";
    form.reset();
    setFile(null);
    msg.dispatchEvent(new Event("input"));
    setBusy(false);
  }
  function leaveCase() {
    state.threadId = null;
    form.classList.remove("following");
    $("#case-banner").hidden = true;
    $(".intake-head h1").textContent = "¿Te escribió un reclutador y algo no cierra?";
    $(".lede").innerHTML = "Pegá el mensaje, subí la búsqueda o pasá el repo de la prueba técnica. Lo revisamos <em>sin ejecutar nada</em>.";
    setBusy(false);
  }
  $("#btn-new-case").addEventListener("click", () => {
    leaveCase();
    form.reset();
    setFile(null);
    msg.dispatchEvent(new Event("input"));
    $("#verdict").hidden = true;
    $("#trace").hidden = true;
    $("#empty").hidden = false;
    $(".layout").classList.remove("has-result");
    state.last = null;
    history.replaceState(null, "", location.pathname);
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  // ------------------------------------------------------------------ traza en vivo
  const trace = {
    t0: 0, timer: null, running: new Map(),
    start(title) {
      $("#empty").hidden = true;
      $("#verdict").hidden = true;
      const el = $("#trace");
      el.hidden = false;
      el.classList.remove("done", "failed", "collapsed");
      $("#trace-toggle").hidden = true;
      $("#trace-title").textContent = title;
      $("#trace-list").innerHTML = "";
      this.running.clear();
      this.t0 = performance.now();
      clearInterval(this.timer);
      this.timer = setInterval(() => ($("#trace-time").textContent = fmtSecs(performance.now() - this.t0)), 100);
      if (matchMedia("(max-width: 980px)").matches) el.scrollIntoView({ behavior: "smooth", block: "start" });
    },
    add(kind, name, note, { running = false, key = null, icon = "" } = {}) {
      const li = document.createElement("li");
      li.className = `trace-item ${kind}${running ? " running" : ""}`;
      li.innerHTML = `<span class="dot">${esc(icon)}</span><span class="what"><span class="name">${esc(name)}</span>${note ? `<span class="note">${esc(note)}</span>` : ""}</span>`;
      $("#trace-list").appendChild(li);
      if (key) this.running.set(key, li);
      return li;
    },
    finish(key, note) {
      const li = this.running.get(key);
      if (!li) return false;
      li.classList.remove("running");
      if (note) {
        let n = $(".note", li);
        if (!n) { n = document.createElement("span"); n.className = "note"; $(".what", li).appendChild(n); }
        n.textContent = note;
      }
      this.running.delete(key);
      return true;
    },
    stop(ok, title) {
      clearInterval(this.timer);
      $("#trace-time").textContent = fmtSecs(performance.now() - this.t0);
      $("#trace").classList.add(ok ? "done" : "failed");
      $("#trace-title").textContent = title;
      this.running.forEach((li) => li.classList.remove("running"));
      if (ok) setTraceCollapsed(true);
    },
  };
  function setTraceCollapsed(on) {
    const t = $("#trace-toggle");
    const n = $$("#trace-list .trace-item").length;
    $("#trace").classList.toggle("collapsed", on);
    t.hidden = false;
    t.setAttribute("aria-expanded", String(!on));
    t.textContent = on ? `Ver los ${n} pasos` : "Ocultar pasos";
  }
  $("#trace-toggle").addEventListener("click", () => setTraceCollapsed(!$("#trace").classList.contains("collapsed")));

  function splitStep(step) {
    // "supervisor → repo_inspector: motivo"  |  "repo_inspector: nota"
    const sup = /^supervisor\s*→\s*([\w]+):\s*(.*)$/s.exec(step || "");
    if (sup) return { supervisor: true, target: sup[1], note: sup[2] };
    const m = /^([\w]+):\s*(.*)$/s.exec(step || "");
    return m ? { node: m[1], note: m[2] } : { note: step || "" };
  }

  function handleNodeEvent({ node, step }) {
    if (node === "intake") {
      trace.add("agent", AGENTS.intake, "Juntamos el mensaje, los links y los archivos.", { icon: "✓" });
      return;
    }
    if (node === "supervisor") {
      const s = splitStep(step);
      if (!s.supervisor) return;
      const target = AGENTS[s.target] || s.target;
      trace.add("sup", s.target === "report_writer" ? "Supervisor cierra el análisis" : `Supervisor consulta a ${target}`, s.note);
      trace.add(s.target === "report_writer" ? "final" : "agent", target, "Trabajando…", { running: true, key: s.target });
      return;
    }
    const s = splitStep(step);
    const note = node === "report_writer" ? "Veredicto listo." : s.note;
    if (!trace.finish(node, note)) trace.add("agent", AGENTS[node] || node, note);
  }

  function replaySteps(steps) {
    $("#trace-list").innerHTML = "";
    trace.add("agent", AGENTS.intake, "Juntamos el mensaje, los links y los archivos.", { icon: "✓" });
    for (const step of steps || []) {
      const s = splitStep(step);
      if (s.supervisor) {
        const target = AGENTS[s.target] || s.target;
        trace.add("sup", s.target === "report_writer" ? "Supervisor cierra el análisis" : `Supervisor consulta a ${target}`, s.note);
      } else if (s.node) {
        trace.add(s.node === "report_writer" ? "final" : "agent", AGENTS[s.node] || s.node, s.node === "report_writer" ? "Veredicto listo." : s.note);
      }
    }
  }

  // ------------------------------------------------------------------ llamadas
  async function streamAnalysis(body) {
    const res = await request("/v1/analyses/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify(body),
    });
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    let result = null;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true }).replace(/\r\n?/g, "\n");
      let idx;
      while ((idx = buf.indexOf("\n\n")) >= 0) {
        const raw = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        let event = "message";
        const data = [];
        for (const line of raw.split("\n")) {
          if (line.startsWith("event:")) event = line.slice(6).trim();
          else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
        }
        if (!data.length) continue;
        let payload;
        try { payload = JSON.parse(data.join("\n")); } catch { continue; }
        if (event === "node") handleNodeEvent(payload);
        else if (event === "result") result = payload;
        else if (event === "error") throw new ApiError(payload.detail || "El análisis falló en el servidor.", 500);
      }
    }
    if (!result) throw new ApiError("La conexión se cortó antes del veredicto. Probá de nuevo.", 0);
    return result;
  }

  async function uploadAnalysis(data, threadId) {
    const fd = new FormData();
    fd.append("file", state.file, state.file.name);
    for (const [k, v] of Object.entries(data)) fd.append(k, v);
    if (threadId) fd.append("thread_id", threadId);
    const res = await request("/v1/analyses/upload", { method: "POST", body: fd });
    return res.json();
  }

  async function jsonPost(path, body) {
    const res = await request(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    return res.json();
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (state.busy) return;
    clearFieldErrors();
    hideError();

    let data = readForm();
    if (state.threadId) data = Object.fromEntries(Object.entries(data).filter(([k]) => FOLLOWUP_FIELDS.includes(k)));
    const { errs, hasInput } = validate(data);
    Object.entries(errs).forEach(([k, v]) => fieldError(k, v));
    if (Object.keys(errs).length) { showError("Revisá los campos marcados."); return; }
    if (!hasInput) {
      showError(state.threadId ? "Agregá algo nuevo: un mensaje, un PDF, un link, el repo o el email." : "Mandá al menos una de estas cosas: el mensaje, un PDF, un link o el repositorio.");
      msg.focus();
      return;
    }

    const following = state.threadId;
    const live = !state.file && !following && settings().stream;
    setBusy(true);
    trace.start(following ? "Sumando lo nuevo al caso…" : "Analizando el caso…");
    if (!live) {
      trace.add("agent", AGENTS.intake, state.file ? `Leyendo ${state.file.name}…` : "Juntando lo que mandaste…", { running: true, key: "_wait" });
      trace.add("sup", "El supervisor está consultando a los especialistas", "El detalle de cada paso aparece al terminar.");
    }
    const sentFile = state.file?.name;

    try {
      let result;
      if (state.file) result = await uploadAnalysis(data, following);
      else if (following) result = await jsonPost(`/v1/analyses/${encodeURIComponent(following)}/messages`, data);
      else if (live) result = await streamAnalysis(data);
      else result = await jsonPost("/v1/analyses", data);

      if (!live) replaySteps(result.steps);
      const lvl = result.verdict.risk_level;
      trace.stop(true, `${LEVELS[lvl]?.label || "Listo"} · ${result.verdict.risk_score}/100`);
      remember(result, data, sentFile);
      renderResult(result);
      enterCase(result.thread_id);
      history.replaceState(null, "", `#caso=${result.thread_id}`);
    } catch (err) {
      trace.stop(false, "No se pudo completar el análisis");
      trace.add("final", "Error", err.message, { icon: "!" });
      if (err.fields) Object.entries(err.fields).forEach(([k, v]) => fieldError(k, v));
      showError(err.message);
      if (err.status === 401) openDialog("#dlg-settings");
      if (!state.last) { /* deja la traza visible con el error */ }
      setBusy(false);
      return;
    }
    setBusy(false);
  });

  // ------------------------------------------------------------------ render del veredicto
  function renderResult(r, { fromHistory = false } = {}) {
    state.last = r;
    state.filter = "all";
    const v = r.verdict;
    const el = $("#verdict");
    if (!v) {
      el.innerHTML = `<div class="card"><h3>Caso ${esc(r.thread_id)}</h3><p>Este caso todavía no tiene veredicto.</p></div>`;
      el.hidden = false;
      return;
    }
    const lvl = LEVELS[v.risk_level] || { label: v.risk_level, title: "" };
    const zone = { low: 0, medium: 1, high: 2, critical: 3 }[v.risk_level] ?? -1;
    const findings = (r.findings || []).filter((f) => f.category !== "positive_signal");
    const redFlags = v.red_flags?.length ? v.red_flags : findings;
    const positives = v.positive_signals || [];
    const sevCounts = SEV_ORDER.reduce((acc, s) => ((acc[s] = redFlags.filter((f) => f.severity === s).length), acc), {});

    el.innerHTML = `
      <article class="card verdict-hero" data-level="${esc(v.risk_level)}">
        <div class="vh-top">
          <div class="score" aria-label="Puntaje de riesgo ${v.risk_score} sobre 100"><span data-count="${v.risk_score}">0</span><small>/100</small></div>
          <div>
            <span class="level-tag">${esc(lvl.label)}</span>
            <p class="vh-title">${esc(lvl.title)}</p>
          </div>
        </div>
        <div class="scale" aria-hidden="true">
          <div class="scale-bar">${[0, 1, 2, 3].map((i) => `<span class="${i === zone ? "on" : ""}"></span>`).join("")}</div>
          <i class="scale-marker" data-left="${Math.max(1, Math.min(99, v.risk_score))}"></i>
          <div class="scale-labels"><span>Bajo</span><span>Medio</span><span>Alto</span><span>Crítico</span></div>
        </div>
        <p class="summary">${esc(v.summary)}</p>
        <div class="vh-meta">
          <span>Caso <code>${esc(r.thread_id)}</code>${r.turns ? ` · ${r.turns} ${r.turns === 1 ? "turno" : "turnos"}` : ""}</span>
          <div class="vh-actions">
            <button class="secondary" data-act="copy">Copiar ID</button>
            <button class="secondary" data-act="json">Descargar JSON</button>
          </div>
        </div>
      </article>

      ${redFlags.length ? `
      <section class="card">
        <h3>Señales de alerta <span class="count">${redFlags.length}</span></h3>
        <div class="filters" role="group" aria-label="Filtrar por severidad">
          <button type="button" data-filter="all" aria-pressed="true">Todas</button>
          ${SEV_ORDER.filter((s) => sevCounts[s]).map((s) => `<button type="button" data-filter="${s}" aria-pressed="false">${SEVERITIES[s]} · ${sevCounts[s]}</button>`).join("")}
        </div>
        <ul class="findings">${sortFindings(redFlags).map(findingHTML).join("")}</ul>
      </section>` : ""}

      ${(v.recommendations?.length || v.safe_next_steps?.length) ? `
      <div class="cols">
        ${v.recommendations?.length ? `<section class="card"><h3>Qué hacer ahora</h3><ol class="steps-list">${v.recommendations.map((x) => `<li><span>${esc(x)}</span></li>`).join("")}</ol></section>` : ""}
        ${v.safe_next_steps?.length ? `<section class="card"><h3>Si querés seguir el proceso</h3><ul class="plain-list">${v.safe_next_steps.map((x) => `<li><span>${esc(x)}</span></li>`).join("")}</ul></section>` : ""}
      </div>` : ""}

      ${positives.length ? `<section class="card"><h3>Señales a favor <span class="count">${positives.length}</span></h3><ul class="plain-list good">${positives.map((x) => `<li><span>${esc(x)}</span></li>`).join("")}</ul></section>` : ""}

      ${(r.documents?.length || v.references?.length) ? `
      <div class="cols">
        ${r.documents?.length ? `<section class="card"><h3>Documentos analizados</h3><ul class="docs-list">${r.documents.map(docHTML).join("")}</ul></section>` : ""}
        ${v.references?.length ? `<section class="card"><h3>Patrones conocidos que coinciden</h3><ul class="refs">${v.references.map(refHTML).join("")}</ul></section>` : ""}
      </div>` : ""}

      <section class="card">
        <h3>Cómo se analizó</h3>
        <div class="agents">${(v.agents_run || []).map((a) => `<span>${esc(AGENTS[a] || a)}</span>`).join("") || "<span>—</span>"}</div>
        ${r.steps?.length ? `<details class="supervisor-log"><summary style="margin-top:14px">Bitácora del supervisor (${r.steps.length} pasos)</summary><ol>${r.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol></details>` : ""}
      </section>

      <section class="card followup-cta">
        <p><strong>¿Te respondió o te mandó algo más?</strong>Sumalo al mismo caso y el riesgo se recalcula con todo junto.</p>
        <button class="primary small" data-act="followup">Agregar al caso</button>
      </section>

      <p class="disclaimer">${esc(v.disclaimer)}</p>`;

    el.hidden = false;
    $(".layout").classList.add("has-result");
    if (fromHistory) { $("#trace").hidden = true; $("#empty").hidden = true; }

    // animaciones: número y marcador
    const counter = $("[data-count]", el);
    const target = +counter.dataset.count;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduce) counter.textContent = target;
    else {
      const t0 = performance.now();
      const tick = (t) => {
        const p = Math.min(1, (t - t0) / 900);
        counter.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
        if (p < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }
    const marker = $(".scale-marker", el);
    requestAnimationFrame(() => requestAnimationFrame(() => (marker.style.left = `${marker.dataset.left}%`)));
  }

  function sortFindings(list) {
    return [...list].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || (b.confidence ?? 0) - (a.confidence ?? 0));
  }
  function findingHTML(f) {
    const conf = Math.round((f.confidence ?? 0) * 100);
    return `<li class="finding" data-sev="${esc(f.severity)}">
      <div class="f-head"><span class="sev">${esc(SEVERITIES[f.severity] || f.severity)}</span><span class="f-title">${esc(f.title)}</span></div>
      ${f.evidence ? `<pre class="f-evidence">${esc(f.evidence)}</pre>` : ""}
      <div class="f-meta">
        <span>${esc(CATEGORIES[f.category] || f.category)}</span>
        <span>${esc(AGENTS[f.source] || f.source)}</span>
        ${f.location ? `<span>📄 ${esc(f.location)}</span>` : ""}
        <span class="conf" title="Confianza">confianza <i style="--c:${conf}%"></i> ${conf}%</span>
      </div>
    </li>`;
  }
  function docHTML(d) {
    const bits = [d.kind, d.pages ? `${d.pages} pág.` : null, d.chars ? `${d.chars.toLocaleString("es-AR")} caracteres` : null, d.links_found ? `${d.links_found} links` : null, d.truncated ? "recortado" : null].filter(Boolean);
    const name = d.url ? `<a href="${esc(d.url)}" target="_blank" rel="noopener noreferrer">${esc(d.name)}</a>` : esc(d.name);
    return `<li><span class="k">${d.source === "upload" ? "PDF" : "LINK"}</span><span>${name}</span><span class="m ${d.ok ? "" : "bad"}">${d.ok ? esc(bits.join(" · ")) : esc(d.error || "No se pudo leer")}</span></li>`;
  }
  function refHTML(ref) {
    const pct = Math.round(Math.max(0, Math.min(1, ref.score)) * 100);
    const title = ref.url ? `<a href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer">${esc(ref.title)}</a>` : `<span class="t">${esc(ref.title)}</span>`;
    return `<li><span class="bar" style="--s:${pct}%" title="Similitud ${ref.score}"></span>${title}</li>`;
  }

  $("#verdict").addEventListener("click", (e) => {
    const f = e.target.closest("[data-filter]");
    if (f) {
      state.filter = f.dataset.filter;
      $$("[data-filter]").forEach((b) => b.setAttribute("aria-pressed", String(b === f)));
      $$(".finding").forEach((li) => (li.hidden = state.filter !== "all" && li.dataset.sev !== state.filter));
      return;
    }
    const act = e.target.closest("[data-act]")?.dataset.act;
    if (!act || !state.last) return;
    if (act === "copy") {
      navigator.clipboard?.writeText(state.last.thread_id).then(() => toast("ID del caso copiado."), () => toast(state.last.thread_id));
    } else if (act === "json") {
      const blob = new Blob([JSON.stringify(state.last, null, 2)], { type: "application/json" });
      const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `recruiter-shield-${state.last.thread_id}.json` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } else if (act === "followup") {
      if (state.threadId !== state.last.thread_id) enterCase(state.last.thread_id);
      window.scrollTo({ top: 0, behavior: "smooth" });
      setTimeout(() => msg.focus({ preventScroll: true }), 350);
    }
  });

  // ------------------------------------------------------------------ historial
  function remember(r, data, fileName) {
    const list = store.get("history", []).filter((h) => h.id !== r.thread_id);
    const prev = store.get("history", []).find((h) => h.id === r.thread_id);
    const title = prev?.title || data.claimed_company || data.sender_name || (data.message ? data.message.slice(0, 60) : null) || fileName || data.repo_url || data.document_url || "Caso sin título";
    list.unshift({ id: r.thread_id, title, level: r.verdict.risk_level, score: r.verdict.risk_score, at: Date.now() });
    store.set("history", list.slice(0, 30));
  }
  function renderHistory() {
    const list = store.get("history", []);
    $("#history-empty").hidden = list.length > 0;
    $("#history-list").innerHTML = list.map((h) => `
      <li><button type="button" data-open="${esc(h.id)}" data-level="${esc(h.level)}">
        <i></i>
        <span class="h-title">${esc(h.title)}<span class="h-sub">${esc(LEVELS[h.level]?.label || "")} · ${new Date(h.at).toLocaleString("es-AR", { dateStyle: "short", timeStyle: "short" })}</span></span>
        <span class="h-score">${h.score}</span>
      </button></li>`).join("");
  }
  async function openCase(id) {
    id = id.trim();
    if (!/^[\w-]{6,64}$/.test(id)) { toast("Ese ID no tiene el formato correcto."); return; }
    try {
      const res = await request(`/v1/analyses/${encodeURIComponent(id)}`);
      const s = await res.json();
      closeDialogs();
      renderResult({ ...s, steps: [] }, { fromHistory: true });
      if (s.verdict) enterCase(id);
      history.replaceState(null, "", `#caso=${id}`);
    } catch (err) {
      toast(err.status === 404 ? "No existe un caso con ese ID." : err.message);
    }
  }
  $("#history-list").addEventListener("click", (e) => { const b = e.target.closest("[data-open]"); if (b) openCase(b.dataset.open); });
  $("#open-case-form").addEventListener("submit", (e) => { e.preventDefault(); openCase($("#open-case-id").value); });

  // ------------------------------------------------------------------ diálogos
  function openDialog(sel) {
    const d = $(sel);
    if (sel === "#dlg-history") renderHistory();
    if (sel === "#dlg-settings") {
      const s = settings();
      $("#set-apikey").value = s.apiKey;
      $("#set-base").value = s.base;
      $("#set-stream").checked = s.stream;
      $("#link-docs").href = `${apiBase()}/docs`;
    }
    if (!d.open) d.showModal();
  }
  function closeDialogs() { $$("dialog[open]").forEach((d) => d.close()); }
  $("#btn-history").addEventListener("click", () => openDialog("#dlg-history"));
  $("#btn-settings").addEventListener("click", () => openDialog("#dlg-settings"));
  $("#btn-privacy").addEventListener("click", () => openDialog("#dlg-privacy"));
  $$("[data-close]").forEach((b) => b.addEventListener("click", closeDialogs));
  $$("dialog").forEach((d) => d.addEventListener("click", (e) => { if (e.target === d) d.close(); }));
  $("#settings-form").addEventListener("submit", (e) => {
    e.preventDefault();
    store.set("apiKey", $("#set-apikey").value.trim());
    store.set("base", $("#set-base").value.trim());
    store.set("stream", $("#set-stream").checked);
    closeDialogs();
    toast("Ajustes guardados.");
    checkHealth();
  });

  // ------------------------------------------------------------------ inicio
  checkHealth();
  setInterval(checkHealth, 30000);
  const m = /#caso=([\w-]{6,64})/.exec(location.hash);
  if (m) openCase(m[1]);
})();
