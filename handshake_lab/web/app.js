/* Handshake Lab arayüzü — bağımlılıksız, çevrimdışı çalışan tek sayfa uygulaması. */
(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const VIEWS = ["desk", "vault", "lists", "system"];
  const VIEW_HEADINGS = {
    desk: "desk-title",
    vault: "vault-title",
    lists: "lists-title",
    system: "system-title",
  };
  const CAPTURE_EXTS = [".cap", ".pcap", ".pcapng", ".hc22000", ".22000"];
  const WORDLIST_EXTS = [".txt", ".lst", ".dict", ".gz"];
  const RULE_EXTS = [".rule", ".txt"];
  const TOOL_KEYS = ["aircrack", "hashcat", "hcxpcapngtool"];
  const TOOL_PIP_LABELS = { aircrack: "aircrack-ng", hashcat: "hashcat", hcxpcapngtool: "hcx" };

  const state = {
    version: "",
    tools: {
      aircrack: { available: false, name: "aircrack-ng" },
      hashcat: { available: false, name: "hashcat" },
      hcxpcapngtool: { available: false, name: "hcxpcapngtool" },
    },
    captures: [],
    wordlists: [],
    rules: [],
    jobs: [],
    limits: {
      capture_bytes: 500 * 1024 * 1024,
      wordlist_bytes: 2 * 1024 * 1024 * 1024,
      rule_bytes: 5 * 1024 * 1024,
    },
    active_job_id: null,
    data_dir: "",
    port: 0,
    load_warning: "",
  };

  const ui = {
    view: "desk",
    captureId: null,
    networkIndex: 0,
    jobId: null,
    reveal: new Set(),
    analyzing: new Set(),
    cancelling: new Set(),
    retrying: new Set(),
    uploadLock: false,
    starting: false,
    systemBusy: false,
    logJobId: null,
    logLines: [],
    logKey: "",
    logInFlightJobId: null,
    logErrorFor: null,
    warnedLoadWarning: "",
  };

  const form = {
    method: "auto",
    wordlistMethod: "auto",
    mode: "wordlist",
    wordlistId: "",
    ruleId: "",
    mask: "",
  };

  let lastCatalogSignature = "";
  let lastVaultSignature = "";
  let lastJobsSignature = "";
  let lastActiveRefSignature = "";
  let stateRequestSeq = 0;
  let appliedStateSeq = 0;
  let stateRequiredSeq = 0;
  let stateInFlight = null;
  let logController = null;

  // ------------------------------------------------------------------ DOM yardımcıları

  function append(parent, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
  }

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key === "dataset") Object.assign(node.dataset, value);
      else if (key === "on") {
        for (const [eventName, handler] of Object.entries(value)) node.addEventListener(eventName, handler);
      } else if (key === "value") node.value = value;
      else if (key === "disabled" || key === "checked" || key === "selected" || key === "hidden") node[key] = Boolean(value);
      else if (value === true) node.setAttribute(key, "");
      else node.setAttribute(key, String(value));
    }
    append(node, children);
    return node;
  }

  function icon(name, size = 18) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `#i-${name}`);
    svg.append(use);
    return svg;
  }

  function clear(node) {
    if (node) node.replaceChildren();
  }

  // ------------------------------------------------------------------ biçimlendirme

  const numberFmt = new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 0 });
  const decimalFmt = new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 1 });
  const dateFmt = new Intl.DateTimeFormat("tr-TR", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
  const fullDateFmt = new Intl.DateTimeFormat("tr-TR", {
    day: "2-digit",
    month: "long",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });

  function formatBytes(bytes) {
    const value = Number(bytes);
    if (!Number.isFinite(value) || value < 0) return "—";
    if (value < 1024) return `${value} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let current = value / 1024;
    let index = 0;
    while (current >= 1024 && index < units.length - 1) {
      current /= 1024;
      index += 1;
    }
    return `${decimalFmt.format(current)} ${units[index]}`;
  }

  function formatNumber(value) {
    const number = Number(value);
    return Number.isFinite(number) ? numberFmt.format(number) : "—";
  }

  function parseDate(iso) {
    const date = new Date(String(iso || ""));
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function formatDate(iso) {
    const date = parseDate(iso);
    return date ? dateFmt.format(date) : "—";
  }

  function formatFullDate(iso) {
    const date = parseDate(iso);
    return date ? fullDateFmt.format(date) : "—";
  }

  function formatWhen(iso) {
    const date = parseDate(iso);
    if (!date) return "—";
    const diff = Date.now() - date.getTime();
    if (diff >= 0 && diff < 60 * 1000) return "az önce";
    if (diff >= 0 && diff < 60 * 60 * 1000) return `${Math.max(1, Math.floor(diff / 60000))} dk önce`;
    if (diff >= 0 && diff < 24 * 60 * 60 * 1000) return `${Math.max(1, Math.floor(diff / 3600000))} sa önce`;
    const now = new Date();
    const sameYear = date.getFullYear() === now.getFullYear();
    return new Intl.DateTimeFormat("tr-TR", {
      day: "2-digit",
      month: "short",
      ...(sameYear ? {} : { year: "2-digit" }),
      hour: "2-digit",
      minute: "2-digit",
    }).format(date);
  }

  function formatDuration(seconds) {
    const total = Math.max(0, Math.round(Number(seconds) || 0));
    if (total < 60) return `${total} sn`;
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    if (h > 0) return `${h} sa ${m} dk`;
    return `${m} dk ${s} sn`;
  }

  function elapsedForJob(job) {
    if (!job) return "—";
    const started = parseDate(job.started_at);
    if (!started) return "—";
    const finished = job.finished_at ? parseDate(job.finished_at) : new Date();
    if (!finished) return "—";
    return formatDuration((finished.getTime() - started.getTime()) / 1000);
  }

  function statusMeta(status) {
    const map = {
      queued: { label: "Sırada", pill: "soft-pill-quiet", icon: "clock" },
      running: { label: "Çalışıyor", pill: "soft-pill-ok", icon: "bolt" },
      found: { label: "Bulundu", pill: "soft-pill-ok", icon: "key" },
      exhausted: { label: "Tükendi", pill: "soft-pill-quiet", icon: "check" },
      failed: { label: "Başarısız", pill: "soft-pill-danger", icon: "alert" },
      cancelled: { label: "İptal edildi", pill: "soft-pill-warn", icon: "stop" },
      interrupted: { label: "Kesildi", pill: "soft-pill-warn", icon: "alert" },
    };
    return map[status] || { label: status || "Bilinmiyor", pill: "soft-pill-quiet", icon: "info" };
  }

  function methodLabel(job) {
    return job.method === "aircrack" ? "Aircrack-ng" : job.method === "hashcat" ? "Hashcat" : "Otomatik";
  }

  function formatLabel(format) {
    if (format === "pcap") return "CAP / PCAP";
    if (format === "pcapng") return "PCAPNG";
    if (format === "hc22000") return "HC22000";
    return String(format || "Dosya").toUpperCase();
  }

  function formatBadgeText(format) {
    if (format === "pcap") return "CAP";
    if (format === "pcapng") return "PCAPNG";
    if (format === "hc22000") return "22000";
    return "FILE";
  }

  function formatBadgeClass(format) {
    if (format === "pcapng") return "format-pcapng";
    if (format === "hc22000") return "format-hc22000";
    return "format-pcap";
  }

  function networkDisplayName(network) {
    return network && network.essid ? network.essid : "(gizli ağ)";
  }

  function networkKey(network) {
    return `${network?.bssid || ""}|${network?.essid || ""}`;
  }

  function networkBadges(network) {
    const badges = [];
    if (network.encryption === "WPA") {
      if (network.handshake > 0) badges.push(["badge-ok", `${network.handshake} el sıkışma`]);
      if (network.pmkid) badges.push(["badge-info", "PMKID"]);
      if (network.hashes > 0) badges.push(["badge-info", `${network.hashes} hash`]);
      if (!badges.length) badges.push(["badge-warn", "veri yok"]);
      return badges;
    }
    if (network.encryption === "WEP") return [["badge-warn", "WEP"]];
    if (network.encryption === "None") return [["badge-muted", "Açık ağ"]];
    if (network.encryption === "No data - WEP or WPA") return [["badge-warn", "Veri yok"]];
    return [["badge-muted", network.encryption || "Bilinmiyor"]];
  }

  function badgeNode([cls, text]) {
    return el("span", { class: `badge ${cls}` }, text);
  }

  function wordlistDisplayName(item) {
    if (!item) return "kelime listesi";
    return item.source === "system" ? item.label || item.name : item.name;
  }

  function wordlistOptionText(item) {
    const parts = [wordlistDisplayName(item), item.size_label];
    if (item.source === "system") parts.push("sistem");
    if (item.compressed) parts.push("otomatik açılır");
    return parts.join(" · ");
  }

  function ruleDisplayName(item) {
    if (!item) return "kural";
    return item.source === "system" ? item.label || item.name : item.name;
  }

  function isFound(job) {
    return job.status === "found" && typeof job.key === "string";
  }

  function foundJobs() {
    return state.jobs
      .filter(isFound)
      .sort((a, b) => String(b.finished_at || b.created_at).localeCompare(String(a.finished_at || a.created_at)));
  }

  // ------------------------------------------------------------------ ağ / API

  async function apiRequest(method, path, body) {
    const options = {
      method,
      cache: "no-store",
      headers: { Accept: "application/json", "X-Handshake-Lab": "1" },
    };
    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(path, options);
    } catch (error) {
      throw Object.assign(new Error("Yerel sunucuya ulaşılamıyor. Uygulamanın açık olduğundan emin ol."), {
        code: "network_error",
      });
    }
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    if (!response.ok) {
      throw Object.assign(new Error(data?.error || `Sunucu hatası (${response.status})`), {
        status: response.status,
        code: data?.code || "http_error",
      });
    }
    return data;
  }

  function setOffline(offline) {
    const banner = $("#offline-banner");
    if (banner) banner.hidden = !offline;
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  // ------------------------------------------------------------------ seçimler ve form durumu

  function getSelectedCapture() {
    return state.captures.find((capture) => capture.id === ui.captureId) || null;
  }

  function getSelectedNetwork() {
    const capture = getSelectedCapture();
    return capture && Array.isArray(capture.networks) ? capture.networks[ui.networkIndex] || null : null;
  }

  function getEngineAvailability(capture, network) {
    const tools = state.tools || {};
    const aircrackAvailable = Boolean(tools.aircrack?.available);
    const hashcatAvailable = Boolean(tools.hashcat?.available);
    const hcxAvailable = Boolean(tools.hcxpcapngtool?.available);
    const isHc22000 = capture?.format === "hc22000";
    const targetUsable = Boolean(network?.usable);
    const aircrack = Boolean(aircrackAvailable && !isHc22000 && network?.aircrack_usable && targetUsable);
    const hashcat = Boolean(hashcatAvailable && targetUsable && (isHc22000 || hcxAvailable));
    return { aircrack, hashcat, auto: aircrack || hashcat, aircrackAvailable, hashcatAvailable, hcxAvailable, isHc22000 };
  }

  function autoEngine(capture, network, mode) {
    const availability = getEngineAvailability(capture, network);
    if (mode === "mask") return availability.hashcat ? "hashcat" : null;
    if (!capture || !network || !network.usable) return null;
    if (availability.isHc22000) return availability.hashcat ? "hashcat" : null;
    if (availability.aircrack) return "aircrack";
    if (availability.hashcat) return "hashcat";
    return null;
  }

  function resolveChosenMethod(mode = form.mode) {
    const capture = getSelectedCapture();
    const network = getSelectedNetwork();
    const availability = getEngineAvailability(capture, network);
    if (mode === "mask") return availability.hashcat ? "hashcat" : null;
    if (form.method === "aircrack") return availability.aircrack ? "aircrack" : null;
    if (form.method === "hashcat") return availability.hashcat ? "hashcat" : null;
    return autoEngine(capture, network, mode);
  }

  function pickDefaultWordlistId() {
    if (!state.wordlists.length) return "";
    const system = state.wordlists.filter((item) => item.source === "system");
    const exact = system.find((item) => String(item.label || item.name).toLowerCase() === "rockyou.txt");
    if (exact) return exact.id;
    const compressedExact = system.find(
      (item) => String(item.label || item.name).toLowerCase() === "rockyou.txt.gz"
    );
    if (compressedExact) return compressedExact.id;
    const rockyou = system.find((item) => String(item.label || item.name).toLowerCase().includes("rockyou"));
    if (rockyou) return rockyou.id;
    const uploaded = state.wordlists.filter((item) => item.source === "uploaded");
    if (uploaded.length) {
      const sorted = [...uploaded].sort((a, b) => String(b.added_at || "").localeCompare(String(a.added_at || "")));
      return sorted[0].id;
    }
    return system[0]?.id || state.wordlists[0].id;
  }

  function ensureFormDefaults() {
    if (form.wordlistId && !state.wordlists.some((item) => item.id === form.wordlistId)) {
      form.wordlistId = "";
    }
    if (!form.wordlistId && state.wordlists.length) {
      form.wordlistId = pickDefaultWordlistId();
    }
    if (form.ruleId && !state.rules.some((item) => item.id === form.ruleId)) form.ruleId = "";
    const capture = getSelectedCapture();
    const network = getSelectedNetwork();
    const availability = getEngineAvailability(capture, network);
    if (form.mode === "mask" && !availability.hashcat) form.mode = "wordlist";
    if (form.mode === "wordlist") {
      if (form.method === "aircrack" && !availability.aircrack) form.method = availability.auto ? "auto" : "hashcat";
      if (form.method === "hashcat" && !availability.hashcat) form.method = availability.auto ? "auto" : "aircrack";
      form.wordlistMethod = form.method;
    } else {
      if (form.method === "aircrack") form.method = "hashcat";
      if (form.method === "hashcat" && !availability.hashcat) form.method = "auto";
    }
  }

  function normalizeState(data) {
    state.version = data.version || "";
    state.port = data.port || state.port;
    state.data_dir = data.data_dir || "";
    state.load_warning = data.load_warning || "";
    state.tools = data.tools || state.tools;
    state.limits = data.limits || state.limits;
    state.active_job_id = data.active_job_id || null;
    state.captures = (Array.isArray(data.captures) ? data.captures : []).map((capture) => ({
      ...capture,
      networks: Array.isArray(capture.networks) ? capture.networks : [],
      analysis:
        capture.analysis && typeof capture.analysis === "object"
          ? capture.analysis
          : { ok: false, message: "Henüz analiz edilmedi.", at: null },
    }));
    state.wordlists = Array.isArray(data.wordlists) ? data.wordlists : [];
    state.rules = Array.isArray(data.rules) ? data.rules : [];
    state.jobs = Array.isArray(data.jobs) ? data.jobs : [];
  }

  function ensureSelections() {
    let capture = state.captures.find((item) => item.id === ui.captureId) || null;
    if (!capture) {
      capture =
        state.captures.find((item) => item.networks.some((network) => network.usable)) ||
        state.captures[0] ||
        null;
      ui.captureId = capture ? capture.id : null;
      ui.networkIndex = 0;
    }
    if (!capture) {
      ui.captureId = null;
      ui.networkIndex = 0;
      return;
    }
    const networks = capture.networks;
    const current = networks[ui.networkIndex];
    const hasUsable = networks.some((network) => network.usable);
    if (!current || (hasUsable && !current.usable)) {
      const firstUsable = networks.findIndex((network) => network.usable);
      ui.networkIndex = firstUsable >= 0 ? firstUsable : 0;
    }
    if (ui.networkIndex < 0 || ui.networkIndex >= networks.length) ui.networkIndex = 0;
  }

  function fetchStateSnapshot(seq) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    return fetch("/api/state", {
      cache: "no-store",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`Sunucu hatası (${response.status})`);
        const data = await response.json();
        return { seq, data };
      })
      .finally(() => clearTimeout(timer));
  }

  /**
   * Poll istekleri tek uçuşa katılır. `fresh: true` mutasyon sonrası çağrılır:
   * daha önce başlamış bir GET'in eski anlık görüntüsü artık uygulanmaz ve
   * mutasyondan sonra başlayan yeni bir GET kesin olarak tamamlanır.
   */
  async function refreshState({ fresh = false } = {}) {
    if (!fresh && stateInFlight) return stateInFlight;
    const seq = ++stateRequestSeq;
    if (fresh) stateRequiredSeq = Math.max(stateRequiredSeq, seq);
    const request = fetchStateSnapshot(seq)
      .then(({ seq: responseSeq, data }) => {
        if (responseSeq >= stateRequiredSeq && responseSeq > appliedStateSeq) {
          appliedStateSeq = responseSeq;
          setOffline(false);
          applyState(data);
        }
        return data;
      })
      .catch(() => {
        if (seq >= stateRequiredSeq) setOffline(true);
        return null;
      })
      .finally(() => {
        if (stateInFlight === request) stateInFlight = null;
      });
    stateInFlight = request;
    return request;
  }

  function applyState(data) {
    normalizeState(data);
    ensureSelections();
    ensureFormDefaults();

    const catalogSignatureParts = [state.tools, state.captures, state.wordlists, state.rules];
    const catalogSignature = JSON.stringify(catalogSignatureParts);
    if (catalogSignature !== lastCatalogSignature) {
      lastCatalogSignature = catalogSignature;
      renderSideStatus();
      renderSystem();
      renderLists();
      renderCaptures();
      renderAttackForm();
    } else {
      renderSideStatus();
    }

    renderStats();
    renderNav();

    const jobsSignature =
      JSON.stringify(
        state.jobs.map((job) => [
          job.id,
          job.status,
          job.progress,
          job.tested,
          job.total,
          job.speed,
          job.key,
          job.error,
          job.message,
          job.started_at,
          job.finished_at,
          job.exit_code,
          job.bssid,
          job.essid,
          job.capture_name,
          job.wordlist_label,
          job.rule_label,
          job.mask,
          job.method,
          job.mode,
          job.created_at,
        ])
      ) + `|${ui.jobId}|${state.active_job_id}`;
    if (jobsSignature !== lastJobsSignature) {
      lastJobsSignature = jobsSignature;
      renderJobs();
    }

    const activeRefSignature = JSON.stringify(
      state.jobs
        .filter((job) => job.status === "queued" || job.status === "running")
        .map((job) => [job.id, job.status, job.capture_id, job.wordlist_id, job.rule_id])
    );
    if (activeRefSignature !== lastActiveRefSignature) {
      lastActiveRefSignature = activeRefSignature;
      renderCaptures();
      if (ui.view === "lists") renderLists();
    }

    const vaultSignature = JSON.stringify(
      foundJobs().map((job) => [
        job.id,
        job.key,
        job.essid,
        job.bssid,
        job.capture_name,
        job.method,
        job.mode,
        job.wordlist_label,
        job.rule_label,
        job.finished_at,
      ])
    );
    if (vaultSignature !== lastVaultSignature) {
      lastVaultSignature = vaultSignature;
      if (ui.view === "vault") renderVault();
    }
    if (ui.jobId) fetchSelectedLog();

    if (state.load_warning && state.load_warning !== ui.warnedLoadWarning) {
      ui.warnedLoadWarning = state.load_warning;
      showToast("info", "Veri dosyası uyarısı", state.load_warning, 7000);
    }
  }

  // ------------------------------------------------------------------ seçim eylemleri

  function chooseCapture(captureId, { preferNetworkIndex = null, rerender = true } = {}) {
    const capture = state.captures.find((item) => item.id === captureId);
    if (!capture) return;
    ui.captureId = capture.id;
    const networks = capture.networks || [];
    let index = Number.isInteger(preferNetworkIndex) ? preferNetworkIndex : -1;
    if (index < 0 || index >= networks.length || !networks[index]?.usable) {
      const firstUsable = networks.findIndex((network) => network.usable);
      index = firstUsable >= 0 ? firstUsable : 0;
    }
    ui.networkIndex = networkCountIndex(index);
    if (rerender) {
      renderCaptures();
      renderAttackForm();
    }
  }

  function networkCountIndex(index) {
    const capture = getSelectedCapture();
    const length = capture?.networks?.length || 0;
    return length ? Math.min(Math.max(0, index), length - 1) : 0;
  }

  function chooseNetwork(index) {
    const capture = getSelectedCapture();
    const network = capture?.networks?.[index];
    if (!network || !network.usable) return;
    ui.networkIndex = index;
    renderCaptures();
    renderAttackForm();
  }

  function selectJob(jobId) {
    const exists = state.jobs.some((job) => job.id === jobId);
    if (!exists) return;
    if (ui.jobId !== jobId) {
      ui.jobId = jobId;
      ui.logJobId = null;
      ui.logLines = [];
      ui.logKey = "";
      ui.logErrorFor = null;
    }
    renderJobs();
    fetchSelectedLog();
  }

  function resetLogStateFor(jobId) {
    if (ui.jobId !== jobId) {
      ui.jobId = jobId;
      ui.logJobId = null;
      ui.logLines = [];
      ui.logKey = "";
      ui.logErrorFor = null;
    }
  }

  // ------------------------------------------------------------------ istatistik / navigasyon

  function renderStats() {
    const captures = state.captures;
    const usableTargets = captures.reduce(
      (total, capture) => total + capture.networks.filter((network) => network.usable).length,
      0
    );
    const capturesWithTarget = captures.filter((capture) =>
      capture.networks.some((network) => network.usable)
    ).length;
    const found = foundJobs();
    const activeRunning = state.jobs.find((job) => job.status === "running") || null;
    const activeQueued = state.jobs.find((job) => job.status === "queued") || null;
    const active = activeRunning || activeQueued;

    $("#stat-captures").textContent = String(captures.length);
    $("#stat-captures-note").textContent = captures.length
      ? `Son eklenen ${formatWhen(captures[captures.length - 1].added_at)}`
      : "Henüz dosya yok";

    $("#stat-targets").textContent = String(usableTargets);
    $("#stat-targets-note").textContent = capturesWithTarget
      ? `${capturesWithTarget} yakalamada el sıkışma var`
      : "El sıkışma bekleniyor";

    $("#stat-found").textContent = String(found.length);
    $("#stat-found-note").textContent = found.length
      ? `Son sonuç ${formatWhen(found[0].finished_at || found[0].created_at)}`
      : "Sonuçlar yerelde saklanır";

    const activeValue = $("#stat-active");
    const activeNote = $("#stat-active-note");
    if (activeRunning) {
      activeValue.textContent = "Çalışıyor";
      activeValue.classList.add("is-running");
      const pct = activeRunning.progress !== null && activeRunning.progress !== undefined
        ? ` · %${decimalFmt.format(activeRunning.progress)}`
        : "";
      activeNote.textContent = `${networkDisplayName(activeRunning)}${pct}`;
    } else if (activeQueued) {
      activeValue.textContent = "Sırada";
      activeValue.classList.remove("is-running");
      activeNote.textContent = `${networkDisplayName(activeQueued)} · sırada bekliyor`;
    } else {
      activeValue.textContent = "Boşta";
      activeValue.classList.remove("is-running");
      activeNote.textContent = "Yeni bir test başlatılabilir";
    }
  }

  function systemReadyState() {
    const tools = state.tools || {};
    const aircrack = Boolean(tools.aircrack?.available);
    const hashcat = Boolean(tools.hashcat?.available);
    const hcx = Boolean(tools.hcxpcapngtool?.available);
    return {
      aircrack,
      hashcat,
      hcx,
      anyReady: aircrack || hashcat,
      allReady: aircrack && hashcat && hcx,
    };
  }

  function renderNav() {
    const activeJobs = state.jobs.filter((job) => job.status === "running" || job.status === "queued");
    const activeCount = activeJobs.length;
    const activeBadge = $("#nav-active-count");
    if (activeCount > 0) {
      activeBadge.hidden = false;
      activeBadge.textContent = String(activeCount);
      activeBadge.classList.add("is-running");
    } else {
      activeBadge.hidden = true;
      activeBadge.classList.remove("is-running");
    }
    const foundCount = foundJobs().length;
    const foundBadge = $("#nav-found-count");
    foundBadge.hidden = foundCount === 0;
    foundBadge.textContent = String(foundCount);

    const readiness = systemReadyState();
    const dotClass = readiness.anyReady ? "is-ready" : "is-warn";
    const navDot = $("#nav-system-dot");
    navDot.classList.remove("is-ready", "is-warn");
    navDot.classList.add(dotClass);
    const mobileDot = $("#mobile-system-dot");
    mobileDot.classList.remove("is-ready", "is-warn");
    mobileDot.classList.add(dotClass);
    const exportBtn = $("#btn-export-results");
    if (exportBtn) exportBtn.disabled = foundCount === 0;
  }

  function renderSideStatus() {
    const readiness = systemReadyState();
    const box = $("#side-ready");
    box.classList.toggle("is-ready", readiness.anyReady);
    box.classList.toggle("is-warn", !readiness.anyReady);
    $("#side-ready-title").textContent = readiness.allReady
      ? "Tüm araçlar hazır"
      : readiness.anyReady
        ? readiness.aircrack
          ? "Kırma motoru hazır"
          : "HC22000 için hazır"
        : "Araçlar eksik";
    const pips = $("#side-tool-pips");
    clear(pips);
    for (const key of TOOL_KEYS) {
      const available = Boolean(state.tools?.[key]?.available);
      pips.append(
        el(
          "span",
          {
            class: `tool-pip ${available ? "is-on" : "is-off"}`,
            title: `${state.tools?.[key]?.name || key}: ${available ? "hazır" : "eksik"}`,
          },
          TOOL_PIP_LABELS[key]
        )
      );
    }
  }

  // ------------------------------------------------------------------ yakalamalar

  function activeJobReferences() {
    const refs = { captures: new Set(), wordlists: new Set(), rules: new Set() };
    for (const job of state.jobs) {
      if (job.status !== "queued" && job.status !== "running") continue;
      if (job.capture_id) refs.captures.add(job.capture_id);
      if (job.wordlist_id) refs.wordlists.add(job.wordlist_id);
      if (job.rule_id) refs.rules.add(job.rule_id);
    }
    return refs;
  }

  function renderCaptures() {
    const list = $("#capture-list");
    const empty = $("#capture-empty");
    clear(list);
    const hasCaptures = state.captures.length > 0;
    empty.hidden = hasCaptures;
    list.hidden = !hasCaptures;
    if (!hasCaptures) return;

    const activeRefs = activeJobReferences();
    for (const capture of state.captures) {
      const selected = capture.id === ui.captureId;
      const analyzing = ui.analyzing.has(capture.id);
      const inUse = activeRefs.captures.has(capture.id);
      const card = el("article", { class: `capture-card${selected ? " is-selected" : ""}`, dataset: { captureId: capture.id } });

      const badge = el("span", { class: `file-badge ${formatBadgeClass(capture.format)}` }, formatBadgeText(capture.format));
      const main = el(
        "span",
        { class: "capture-main" },
        el("span", { class: "capture-name", title: capture.name }, capture.name),
        el(
          "span",
          { class: "capture-meta" },
          `${formatLabel(capture.format)} · ${formatBytes(capture.size)} · ${formatWhen(capture.added_at)}`
        )
      );
      const selectBtn = el(
        "button",
        {
          class: "capture-select",
          type: "button",
          "aria-pressed": String(selected),
          title: "Yakalamayı seç",
          on: { click: () => chooseCapture(capture.id) },
        },
        badge,
        main
      );
      const deleteBtn = el(
        "button",
        {
          class: "icon-btn is-danger",
          type: "button",
          "aria-label": `${capture.name} yakalamasını sil`,
          title: inUse ? "Etkin bir iş bu yakalamayı kullanıyor; önce işi iptal et." : "Yakalamayı sil",
          disabled: analyzing || inUse,
          on: { click: () => deleteCapture(capture) },
        },
        icon("trash", 15)
      );
      card.append(el("div", { class: "capture-top" }, selectBtn, deleteBtn));

      if (analyzing) {
        card.append(
          el(
            "div",
            { class: "capture-note is-info" },
            el("span", { class: "spinner" }),
            el("span", { class: "capture-note-text" }, "Yakalama analiz ediliyor…")
          )
        );
      } else if (!capture.analysis?.ok || !capture.analysis?.at) {
        const hasAttempt = Boolean(capture.analysis?.at);
        const isError = hasAttempt && !capture.analysis?.ok;
        const note = el(
          "div",
          { class: `capture-note${isError ? " is-error" : ""}` },
          icon(isError ? "alert" : "info", 14),
          el(
            "span",
            { class: "capture-note-text" },
            capture.analysis?.message || "Yakalama henüz analiz edilmedi."
          ),
          el(
            "button",
            {
              class: "text-link capture-note-action",
              type: "button",
              on: { click: () => analyzeCapture(capture.id, { fromUpload: false }) },
            },
            hasAttempt ? "Tekrar analiz et" : "Analiz et"
          )
        );
        card.append(note);
      } else if (capture.networks.length && !capture.networks.some((network) => network.usable)) {
        card.append(
          el(
            "div",
            { class: "capture-note is-info" },
            icon("info", 14),
            el("span", { class: "capture-note-text" }, capture.analysis.message || "Bu yakalamada kullanılabilir hedef yok."),
            el(
              "button",
              {
                class: "text-link capture-note-action",
                type: "button",
                on: { click: () => analyzeCapture(capture.id, { fromUpload: false }) },
              },
              "Yeniden analiz et"
            )
          )
        );
      }

      if (capture.networks.length && !analyzing) {
        const networkList = el("div", { class: "network-list" });
        capture.networks.forEach((network, index) => {
          const isSelected = selected && index === ui.networkIndex;
          const row = el(
            "button",
            {
              class: `network-row${isSelected ? " is-selected" : ""}`,
              type: "button",
              disabled: !network.usable,
              "aria-pressed": String(isSelected),
              title: network.usable ? "Bu ağı hedef seç" : "Bu ağ için kullanılabilir WPA/WPA2 el sıkışması ya da PMKID yok",
              dataset: { networkIndex: String(index) },
              on: { click: () => chooseNetwork(index) },
            },
            el("span", { class: "network-radio", "aria-hidden": "true" }),
            el(
              "span",
              { class: "network-body" },
              el("span", { class: "network-ssid", title: networkDisplayName(network) }, networkDisplayName(network)),
              el("span", { class: "network-bssid" }, network.bssid)
            ),
            el("span", { class: "network-badges" }, ...networkBadges(network).map(badgeNode))
          );
          networkList.append(row);
        });
        card.append(networkList);
      } else if (!analyzing && capture.analysis?.ok && !capture.networks.length) {
        card.append(el("div", { class: "network-empty" }, "Bu yakalamada ağ bulunamadı."));
      }

      list.append(card);
    }
  }

  function renderWordlistHint() {
    const hint = $("#wordlist-hint");
    if (!hint) return;
    hint.classList.remove("is-warn", "is-error");
    if (!state.wordlists.length) {
      hint.textContent =
        "Henüz kelime listesi yok. Listeler sekmesinden yükle ya da Kali'de 'sudo apt install -y wordlists' komutunu çalıştır.";
      hint.classList.add("is-warn");
      return;
    }
    const selected = state.wordlists.find((item) => item.id === form.wordlistId);
    if (!selected) {
      hint.textContent = "Bir kelime listesi seç.";
      return;
    }
    if (selected.compressed) {
      hint.textContent = "Seçilen .gz arşivi iş başlarken uygulamanın veri klasörüne açılır; sistemdeki dosya değişmez.";
    } else {
      hint.textContent = "Adaylar kelime listesindeki sırayla denenir. Daha büyük listeler daha uzun sürebilir.";
    }
  }

  function populateWordlistSelect() {
    const select = $("#wordlist-select");
    clear(select);
    if (!state.wordlists.length) {
      select.append(el("option", { value: "", text: "Kelime listesi yok" }));
      select.disabled = true;
      select.value = "";
      return;
    }
    const uploaded = state.wordlists.filter((item) => item.source === "uploaded");
    const system = state.wordlists.filter((item) => item.source !== "uploaded");
    if (uploaded.length) {
      const group = el("optgroup", { label: "Yüklediklerin" });
      for (const item of uploaded) group.append(el("option", { value: item.id, text: wordlistOptionText(item) }));
      select.append(group);
    }
    if (system.length) {
      const group = el("optgroup", { label: "Sistem listeleri" });
      for (const item of system) group.append(el("option", { value: item.id, text: wordlistOptionText(item) }));
      select.append(group);
    }
    select.disabled = false;
    select.value = form.wordlistId;
    if (select.value !== form.wordlistId) {
      form.wordlistId = state.wordlists[0]?.id || "";
      select.value = form.wordlistId;
    }
  }

  function populateRuleSelect() {
    const select = $("#rule-select");
    clear(select);
    select.append(el("option", { value: "", text: "Kural yok (yalnızca kelime listesi)" }));
    const uploaded = state.rules.filter((item) => item.source === "uploaded");
    const system = state.rules.filter((item) => item.source !== "uploaded");
    if (uploaded.length) {
      const group = el("optgroup", { label: "Yüklediklerin" });
      for (const item of uploaded) {
        group.append(el("option", { value: item.id, text: `${ruleDisplayName(item)} · ${item.size_label}` }));
      }
      select.append(group);
    }
    if (system.length) {
      const group = el("optgroup", { label: "Sistem kuralları" });
      for (const item of system) {
        group.append(el("option", { value: item.id, text: `${ruleDisplayName(item)} · ${item.size_label}` }));
      }
      select.append(group);
    }
    select.value = form.ruleId;
    if (select.value !== form.ruleId) {
      form.ruleId = "";
      select.value = "";
    }
  }

  function renderAttackForm() {
    const empty = $("#attack-empty");
    const formEl = $("#attack-form");
    const capture = getSelectedCapture();
    const network = getSelectedNetwork();
    const analyzing = capture ? ui.analyzing.has(capture.id) : false;
    const usableInCapture = capture ? capture.networks.some((item) => item.usable) : false;

    if (!capture) {
      empty.hidden = false;
      formEl.hidden = true;
      $("#attack-empty-title").textContent = "Önce bir hedef seç";
      $("#attack-empty-text").textContent =
        "Soldaki yakalamalardan birini seçtiğinde kırılabilir ağlar burada listelenir.";
      return;
    }
    if (analyzing && !capture.networks.length) {
      empty.hidden = false;
      formEl.hidden = true;
      $("#attack-empty-title").textContent = "Yakalama analiz ediliyor";
      $("#attack-empty-text").textContent =
        "Ağlar ve el sıkışma bilgileri çıkarılıyor. Birkaç saniye sürebilir.";
      return;
    }
    if (!capture.analysis?.ok || !network || !network.usable) {
      empty.hidden = false;
      formEl.hidden = true;
      if (!capture.analysis?.ok) {
        $("#attack-empty-title").textContent = usableInCapture ? "Hedef seçilemedi" : "Analiz gerekiyor";
        $("#attack-empty-text").textContent =
          capture.analysis?.message || "Bu yakalamayı analiz ettiğinde uygun ağlar burada görünecek.";
      } else {
        $("#attack-empty-title").textContent = "Uygun hedef yok";
        $("#attack-empty-text").textContent =
          "Bu yakalamada kırılabilir WPA/WPA2 el sıkışması ya da PMKID bulunamadı. Başka bir yakalama seç ya da yeni bir yakalama ekle.";
      }
      return;
    }

    ensureFormDefaults();
    const availability = getEngineAvailability(capture, network);
    empty.hidden = true;
    formEl.hidden = false;

    const targetCard = $("#target-card");
    clear(targetCard);
    targetCard.append(
      el("div", { class: "target-icon" }, icon("radio", 18)),
      el(
        "div",
        { class: "target-info" },
        el("div", { class: "target-ssid", title: networkDisplayName(network) }, networkDisplayName(network)),
        el("div", { class: "target-bssid" }, network.bssid),
        el("div", { class: "target-badges" }, ...networkBadges(network).map(badgeNode))
      )
    );

    const methodButtons = $$("#method-segment [data-method]");
    for (const button of methodButtons) {
      const method = button.dataset.method;
      let disabled = false;
      let reason = "";
      if (method === "auto") {
        disabled = form.mode === "mask" ? !availability.hashcat : !availability.auto;
        if (disabled) {
          reason =
            form.mode === "mask"
              ? "Maske modu için Hashcat gerekli."
              : "Bu hedef için çalıştırılabilecek bir motor hazır değil.";
        }
      } else if (method === "aircrack") {
        disabled = !availability.aircrack || form.mode === "mask";
        if (disabled) {
          if (form.mode === "mask") reason = "Maske modu yalnızca Hashcat ile kullanılabilir.";
          else if (!availability.aircrackAvailable) reason = "aircrack-ng kurulu değil.";
          else if (availability.isHc22000) reason = "22000 dosyaları yalnızca Hashcat ile denenir.";
          else if (!network.aircrack_usable) reason = "aircrack-ng bu ağ için tam el sıkışma veya PMKID görmüyor.";
          else reason = "Bu hedef için uygun değil.";
        }
      } else if (method === "hashcat") {
        disabled = !availability.hashcat;
        if (disabled) {
          if (!availability.hashcatAvailable) reason = "hashcat kurulu değil.";
          else if (!availability.isHc22000 && !availability.hcxAvailable) reason = "CAP dosyası için hcxpcapngtool kurulu değil.";
          else reason = "Bu hedef için uygun değil.";
        }
      }
      button.disabled = disabled;
      button.setAttribute("aria-pressed", String(form.method === method));
      button.title = disabled ? reason : "";
    }

    const modeButtons = $$("#mode-segment [data-mode]");
    for (const button of modeButtons) {
      const mode = button.dataset.mode;
      const disabled = mode === "mask" && !availability.hashcat;
      button.disabled = disabled;
      button.setAttribute("aria-pressed", String(form.mode === mode));
      button.title = disabled ? "Maske modu için Hashcat (ve CAP dosyaları için hcxpcapngtool) gerekli." : "";
    }

    const resolved = resolveChosenMethod(form.mode);
    const methodHint = $("#method-hint");
    methodHint.classList.remove("is-warn");
    if (form.method === "auto") {
      if (resolved === "aircrack") {
        methodHint.textContent = "Otomatik seçim: Aircrack-ng · CPU üzerinde kelime listesi.";
      } else if (resolved === "hashcat") {
        methodHint.textContent =
          form.mode === "mask"
            ? "Otomatik seçim: Hashcat · maske modu."
            : availability.isHc22000
              ? "22000 dosyası Hashcat ile denenir."
              : "Otomatik seçim: Hashcat · 22000 formatına dönüştürülür.";
      } else {
        methodHint.textContent = "Bu hedef için çalıştırılabilecek motor yok. Araçları Sistem sekmesinden kontrol et.";
        methodHint.classList.add("is-warn");
      }
    } else if (form.method === "aircrack") {
      methodHint.textContent = "CPU üzerinde kelime listesi dener; kural ve maske desteklemez.";
    } else {
      methodHint.textContent =
        "GPU varsa hızlıdır; kelime listesi, kural ve maske destekler. CAP dosyası 22000 formatına dönüştürülür.";
    }

    const isMask = form.mode === "mask";
    $("#wordlist-field").hidden = isMask;
    $("#mask-field").hidden = !isMask;
    populateWordlistSelect();
    populateRuleSelect();
    renderWordlistHint();

    const ruleField = $("#rule-field");
    ruleField.hidden = isMask || resolved !== "hashcat";

    const maskInput = $("#mask-input");
    if (isMask && !form.mask) form.mask = "?d?d?d?d?d?d?d?d";
    maskInput.value = form.mask;

    updateFormSummary();
  }

  function maskAnalysis(rawValue) {
    const mask = String(rawValue || "").trim();
    if (!mask) return { error: "Maske boş olamaz." };
    if (mask.length > 64) return { error: "Maske en fazla 64 karakter olabilir." };
    if (mask.startsWith("-")) return { error: "Maske tire (-) ile başlayamaz." };
    if (/[^\x20-\x7e]/.test(mask)) return { error: "Maske yalnızca yazdırılabilir ASCII karakterler içerebilir." };
    const sizes = { l: 26, u: 26, d: 10, h: 16, H: 16, s: 33, a: 95, b: 256 };
    let total = 1;
    for (let i = 0; i < mask.length; ) {
      if (mask[i] === "?") {
        const next = mask[i + 1];
        if (!next) return { error: "Eksik maske placeholder'ı: soru işaretinden sonra bir karakter olmalı (ör. ?d)." };
        if ("1234".includes(next)) return { error: "Özel karakter setleri (?1–?4) bu arayüzde tanımlı değil." };
        if (next === "?") {
          i += 2;
          continue;
        }
        if (!Object.prototype.hasOwnProperty.call(sizes, next)) {
          return { error: "Geçersiz maske placeholder'ı. Desteklenenler: ?l ?u ?d ?h ?H ?s ?a ?b ??." };
        }
        total *= sizes[next];
        i += 2;
      } else {
        i += 1;
      }
    }
    return { keyspace: total, mask };
  }

  function summaryLine(iconName, contentParts, tone = "") {
    const text = el("span", {}, ...contentParts);
    return el("div", { class: `summary-line${tone ? ` ${tone}` : ""}` }, icon(iconName, 13), text);
  }

  function updateFormSummary() {
    const summary = $("#job-summary");
    const startBtn = $("#btn-start");
    if (!summary || !startBtn) return;
    const capture = getSelectedCapture();
    const network = getSelectedNetwork();
    if (!capture || !network || !network.usable) return;
    clear(summary);
    const availability = getEngineAvailability(capture, network);
    const resolved = resolveChosenMethod(form.mode);
    const isMask = form.mode === "mask";
    let canRun = Boolean(resolved);
    let errorText = "";
    let warningText = "";

    summary.append(
      summaryLine("target", ["Hedef: ", el("strong", {}, networkDisplayName(network)), ` · ${network.bssid}`])
    );

    if (isMask) {
      const analysis = maskAnalysis(form.mask);
      const sizeText = analysis.keyspace ? `${formatNumber(analysis.keyspace)} aday` : "";
      summary.append(
        summaryLine("hash", [
          "Deneme: ",
          el("strong", {}, `Hashcat${form.method === "auto" ? " (otomatik)" : ""} · Maske`),
          ...(sizeText ? [` · ${sizeText}`] : [""]),
        ])
      );
      if (analysis.error) {
        errorText = analysis.error;
        canRun = false;
      } else if (!availability.hashcat) {
        errorText = "Maske modu için Hashcat ve CAP dosyaları için hcxpcapngtool gerekli.";
        canRun = false;
      } else if (analysis.keyspace >= 1_000_000_000) {
        warningText = `Çok büyük arama alanı (${formatNumber(analysis.keyspace)} aday). Bu iş saatler ya da günler sürebilir.`;
      } else if (analysis.keyspace >= 100_000_000) {
        warningText = `Büyük arama alanı (${formatNumber(analysis.keyspace)} aday). Bir süre sürebilir.`;
      }
    } else {
      const wordlist = state.wordlists.find((item) => item.id === form.wordlistId);
      const rule = state.rules.find((item) => item.id === form.ruleId);
      const engineLabel = resolved === "aircrack"
        ? `Aircrack-ng${form.method === "auto" ? " (otomatik)" : ""}`
        : resolved === "hashcat"
          ? `Hashcat${form.method === "auto" ? " (otomatik)" : ""}`
          : form.method === "auto"
            ? "Uygun motor yok"
            : methodLabel({ method: form.method });
      const attackLabel = wordlist
        ? `${wordlistDisplayName(wordlist)}${rule && resolved === "hashcat" ? ` + ${ruleDisplayName(rule)}` : ""}`
        : "Kelime listesi seçilmedi";
      summary.append(
        summaryLine("bolt", ["Deneme: ", el("strong", {}, engineLabel), ` · ${attackLabel}`])
      );
      if (!state.wordlists.length || !wordlist) {
        errorText = "Kelime listesi yok. Listeler sekmesinden bir liste yükle ya da sistem listesini kur.";
        canRun = false;
      } else if (!resolved) {
        errorText =
          form.method === "auto"
            ? "Bu hedef için çalıştırılabilecek motor hazır değil. Araçları Sistem sekmesinden kontrol et."
            : `${methodLabel({ method: form.method })} bu hedef için kullanılamıyor.`;
        canRun = false;
      }
    }

    if (warningText) summary.append(summaryLine("alert", [warningText], "is-warn"));
    if (errorText) summary.append(summaryLine("alert", [errorText], "is-error"));

    const busy = ui.starting;
    startBtn.disabled = !canRun || busy;
    startBtn.classList.toggle("is-busy", busy);
    const label = startBtn.querySelector("span");
    const use = startBtn.querySelector("use");
    if (label) label.textContent = busy ? "Sıraya alınıyor…" : "Testi başlat";
    if (use) use.setAttribute("href", busy ? "#i-refresh" : "#i-play");
  }

  // ------------------------------------------------------------------ işler

  function renderJobs() {
    const jobs = [...state.jobs].sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
    const activeJobs = jobs.filter((job) => job.status === "running" || job.status === "queued");
    const countPill = $("#jobs-count-pill");
    countPill.textContent = jobs.length
      ? `${jobs.length} iş${activeJobs.length ? ` · ${activeJobs.length} etkin` : ""}`
      : "0 iş";

    if (!ui.jobId || !jobs.some((job) => job.id === ui.jobId)) {
      const preferred =
        jobs.find((job) => job.status === "running") ||
        jobs.find((job) => job.status === "queued") ||
        jobs[0] ||
        null;
      resetLogStateFor(preferred ? preferred.id : null);
    }
    const selectedJob = jobs.find((job) => job.id === ui.jobId) || null;

    const list = $("#jobs-list");
    const focusedJobId =
      list.contains(document.activeElement) && document.activeElement?.dataset
        ? document.activeElement.dataset.jobId || null
        : null;
    clear(list);
    if (!jobs.length) {
      list.append(
        el(
          "div",
          { class: "jobs-empty" },
          icon("terminal", 23),
          el("strong", {}, "Henüz iş yok"),
          el("br"),
          "Bir hedef seçip “Testi başlat”a bastığında işler burada listelenir."
        )
      );
      renderJobDetail(null);
      return;
    }

    for (const job of jobs) {
      const selected = job.id === ui.jobId;
      const isRunning = job.status === "running";
      const progress = job.progress;
      const progressClass = ["queued", "running", "found", "exhausted", "failed", "cancelled", "interrupted"].includes(job.status)
        ? job.status
        : "";
      const bar = el(
        "div",
        {
          class: `job-progress is-${progressClass}${isRunning && (progress === null || progress === undefined) ? " is-indeterminate" : ""}`,
          role: "progressbar",
          "aria-label": `${networkDisplayName(job)} işi ilerlemesi`,
          "aria-valuemin": "0",
          "aria-valuemax": "100",
          ...(progress !== null && progress !== undefined ? { "aria-valuenow": String(Math.round(progress)) } : {}),
        },
        el("span", { style: `width:${progress !== null && progress !== undefined ? Math.max(0, Math.min(100, progress)) : 0}%` })
      );
      let statusText = statusMeta(job.status).label;
      if (isRunning) statusText = `Çalışıyor${job.speed ? ` · ${job.speed}` : ""}`;
      else if (job.status === "found") statusText = "Parola bulundu";
      else if (job.status === "exhausted") statusText = "Liste tükendi";
      else if (job.status === "failed") statusText = "Hata";
      else if (job.status === "cancelled") statusText = "İptal edildi";
      else if (job.status === "interrupted") statusText = "Kesildi";
      const footRight =
        progress !== null && progress !== undefined
          ? `%${decimalFmt.format(progress)}`
          : job.tested !== null && job.tested !== undefined
            ? formatNumber(job.tested)
            : `#${String(job.id).slice(-4)}`;
      const item = el(
        "button",
        {
          class: `job-item${selected ? " is-selected" : ""}`,
          type: "button",
          "aria-pressed": String(selected),
          dataset: { jobId: job.id },
          on: { click: () => selectJob(job.id) },
        },
        el(
          "div",
          { class: "job-item-top" },
          el("span", { class: `status-dot ${job.status}` }),
          el("span", { class: "job-title" }, networkDisplayName(job)),
          el("span", { class: "job-time" }, formatWhen(job.created_at))
        ),
        el(
          "div",
          { class: "job-sub" },
          `${methodLabel(job)} · ${job.mode === "mask" ? "Maske" : job.wordlist_label || "Kelime listesi"}`
        ),
        bar,
        el(
          "div",
          { class: "job-foot" },
          el("span", { class: job.status === "running" ? "is-running" : job.status === "found" ? "is-found" : job.status === "failed" ? "is-failed" : "" }, statusText),
          el("span", {}, footRight)
        )
      );
      list.append(item);
    }
    renderJobDetail(selectedJob);
    if (focusedJobId) {
      const target = Array.from(list.children).find((item) => item.dataset.jobId === focusedJobId);
      if (target) target.focus({ preventScroll: true });
    }
  }

  function detailChip(iconName, label, value, title = "") {
    return el(
      "span",
      { class: "detail-chip", title: title || `${label}: ${value}` },
      icon(iconName, 12),
      `${label}: `,
      el("strong", {}, value)
    );
  }

  function jobResultCard(job) {
    const meta = statusMeta(job.status);
    if (job.status === "found" && typeof job.key === "string") {
      const revealed = ui.reveal.has(job.id);
      const hiddenText = "•".repeat(Math.min(Math.max(job.key.length, 8), 16));
      const valueNode = el("div", { class: `result-text${revealed ? "" : " result-key-hidden"}` }, revealed ? job.key : hiddenText);
      const toggleBtn = el(
        "button",
        {
          class: "btn btn-secondary btn-small",
          type: "button",
          "data-focus-key": "toggle-key",
          "aria-label": `${networkDisplayName(job)} parolasını ${revealed ? "gizle" : "göster"}`,
          on: { click: () => toggleReveal(job.id) },
        },
        icon(revealed ? "eye-off" : "eye", 14),
        revealed ? "Gizle" : "Göster"
      );
      const copyBtn = el(
        "button",
        {
          class: "btn btn-primary btn-small",
          type: "button",
          "data-focus-key": "copy-key",
          "aria-label": `${networkDisplayName(job)} parolasını kopyala`,
          on: { click: () => copyKey(job) },
        },
        icon("copy", 14),
        "Kopyala"
      );
      return el(
        "div",
        { class: "result-card is-found" },
        el(
          "div",
          { class: "result-body" },
          el("div", { class: "result-label" }, icon("key", 12), "Bulunan parola"),
          valueNode
        ),
        el("div", { class: "result-actions" }, toggleBtn, copyBtn),
        el(
          "p",
          { class: "result-hint" },
          "Parola, işin doğrulama sonucundan okundu. Ekran görüntülerini paylaşırken gizli tut."
        )
      );
    }
    let label = meta.label;
    let iconName = meta.icon;
    let text = job.message || "İş sırada bekliyor.";
    let tone = job.status;
    if (job.status === "failed") {
      label = "Hata";
      iconName = "alert";
      text = job.error || job.message || "İş başarısız oldu.";
    } else if (job.status === "exhausted") {
      label = "Tamamlandı";
      iconName = "check";
      text = job.message || "Aday alanı tükendi; parola bu kümede yok.";
    } else if (job.status === "cancelled") {
      label = "İptal edildi";
      iconName = "stop";
      text = job.message || "İş iptal edildi.";
    } else if (job.status === "interrupted") {
      label = "Kesildi";
      iconName = "alert";
      text = job.error || job.message || "İş tamamlanmadan uygulama kapandı.";
    } else if (job.status === "queued") {
      label = "Sırada";
      iconName = "clock";
      text = "İş sıraya alındı. Önceki iş tamamlandığında otomatik başlayacak.";
    } else if (job.status === "running") {
      label = "Çalışıyor";
      iconName = "bolt";
      text = job.message || "Adaylar deneniyor…";
    }
    return el(
      "div",
      { class: `result-card is-${tone}` },
      el(
        "div",
        { class: "result-body" },
        el("div", { class: "result-label" }, icon(iconName, 12), label),
        el("div", { class: "result-text" }, text)
      )
    );
  }

  function renderJobDetail(job) {
    const detail = $("#job-detail");
    if (!job) {
      clear(detail);
      delete detail.dataset.jobId;
      detail.append(
        el(
          "div",
          { class: "detail-empty" },
          icon("terminal", 31),
          el("p", {}, "Bir iş seçildiğinde ilerleme, sonuç ve araç günlüğü burada görünecek.")
        )
      );
      return;
    }
    const oldLog = $(".console-log", detail);
    const oldJobId = detail.dataset.jobId || null;
    const oldLogScrollTop = oldLog ? oldLog.scrollTop : 0;
    const sameJobLog = Boolean(oldLog && oldJobId === job.id);
    const stickToBottom = !sameJobLog || oldLog.scrollHeight - oldLog.scrollTop - oldLog.clientHeight < 36;
    const activeEl = document.activeElement;
    const activeFocusKey = activeEl && detail.contains(activeEl) ? activeEl.getAttribute("data-focus-key") : null;
    const meta = statusMeta(job.status);
    const active = job.status === "running" || job.status === "queued";
    const progress = job.progress;
    const progressValue = progress !== null && progress !== undefined ? Math.max(0, Math.min(100, progress)) : null;
    const indeterminate = job.status === "running" && progressValue === null;
    const progressForBar =
      job.status === "found" || job.status === "exhausted" ? 100 : progressValue !== null ? progressValue : 0;

    const titleLine = el(
      "h3",
      { class: "detail-title" },
      networkDisplayName(job),
      el("span", { class: `soft-pill ${meta.pill}` }, icon(meta.icon, 12), meta.label)
    );

    const actions = el("div", { class: "detail-actions" });
    if (active) {
      const cancelling = ui.cancelling.has(job.id);
      actions.append(
        el(
          "button",
          {
            class: "btn btn-secondary btn-small",
            type: "button",
            "data-focus-key": "cancel",
            disabled: cancelling,
            on: { click: () => cancelJob(job) },
          },
          icon("stop", 13),
          cancelling ? "İptal ediliyor…" : "İptal et"
        )
      );
    } else {
      const retrying = ui.retrying.has(job.id);
      actions.append(
        el(
          "button",
          {
            class: "btn btn-secondary btn-small",
            type: "button",
            "data-focus-key": "retry",
            disabled: retrying,
            title: "Aynı ayarlarla yeni bir iş oluştur",
            on: { click: () => retryJob(job) },
          },
          icon("retry", 13),
          retrying ? "Hazırlanıyor…" : "Tekrar dene"
        ),
        el(
          "button",
          {
            class: "icon-btn is-danger",
            type: "button",
            "data-focus-key": "delete-job",
            "aria-label": "İşi sil",
            title: state.active_job_id === job.id
              ? "İşçi süreci kapanıyor; bir saniye sonra tekrar dene."
              : "İşi ve günlüğünü sil",
            disabled: state.active_job_id === job.id,
            on: { click: () => deleteJob(job) },
          },
          icon("trash", 15)
        )
      );
    }

    const head = el(
      "div",
      { class: "detail-head" },
      el(
        "div",
        {},
        el("div", { class: "detail-eyebrow" }, `İş #${String(job.id).slice(-5).toUpperCase()}`),
        titleLine,
        el("div", { class: "detail-bssid" }, job.bssid || "—")
      ),
      actions
    );

    const chips = el(
      "div",
      { class: "detail-chips" },
      detailChip("terminal", "Motor", methodLabel(job)),
      detailChip(
        job.mode === "mask" ? "hash" : "library",
        job.mode === "mask" ? "Maske" : "Liste",
        job.mode === "mask" ? job.mask || "—" : job.wordlist_label || "—",
        job.mode === "mask" ? `Maske: ${job.mask || ""}` : `Kelime listesi: ${job.wordlist_label || ""}`
      ),
      ...(job.mode !== "mask" && job.rule_label
        ? [detailChip("hash", "Kural", job.rule_label)]
        : []),
      detailChip("file", "Yakalama", job.capture_name || "—")
    );

    const progressText = job.status === "found"
      ? "Parola doğrulandı"
      : job.status === "exhausted"
        ? "Aday alanı tükendi"
        : job.status === "queued"
          ? "Sırada bekliyor"
          : job.status === "running"
            ? job.message || "Çalışıyor…"
            : meta.label;
    const percentText = progressValue !== null
      ? `%${decimalFmt.format(progressValue)}`
      : job.status === "found" || job.status === "exhausted"
        ? "%100"
        : indeterminate
          ? "Hesaplanıyor…"
          : "—";
    const progressMeta = el(
      "div",
      { class: "detail-progress-meta" },
      el("strong", {}, progressText),
      el("span", {}, percentText)
    );
    const progressBar = el(
      "div",
      {
        class: `detail-progress-bar is-${job.status}${indeterminate ? " is-indeterminate" : ""}`,
        role: "progressbar",
        "aria-label": `${networkDisplayName(job)} işi ilerlemesi`,
        "aria-valuemin": "0",
        "aria-valuemax": "100",
        ...(progressValue !== null ? { "aria-valuenow": String(Math.round(progressValue)) } : {}),
      },
      el("span", { style: `width:${progressForBar}%` })
    );
    const progressNode = el("div", { class: "detail-progress" }, progressMeta, progressBar);

    const stats = el(
      "div",
      { class: "detail-stats" },
      el(
        "div",
        { class: "detail-stat" },
        el("span", {}, "Denenen"),
        el("strong", {}, job.tested !== null && job.tested !== undefined ? formatNumber(job.tested) : "—")
      ),
      el(
        "div",
        { class: "detail-stat" },
        el("span", {}, "Toplam"),
        el("strong", {}, job.total !== null && job.total !== undefined ? formatNumber(job.total) : "—")
      ),
      el("div", { class: "detail-stat" }, el("span", {}, "Hız"), el("strong", {}, job.speed || "—")),
      el("div", { class: "detail-stat" }, el("span", {}, "Süre"), el("strong", {}, elapsedForJob(job)))
    );

    const logLoaded = ui.logJobId === job.id;
    const logLines = logLoaded ? ui.logLines : null;
    const live = job.status === "running" || job.status === "queued";
    const logPlaceholder = logLines === null
      ? ui.logErrorFor === job.id
        ? "Günlük yüklenemedi; yeniden denenecek…"
        : "Günlük yükleniyor…"
      : logLoaded && logLines.length === 0
        ? "Bu iş için henüz günlük kaydı yok."
        : "";
    const logPre = el(
      "pre",
      {
        class: `console-log${logPlaceholder ? " is-empty" : ""}`,
        tabindex: "0",
        "data-focus-key": "log",
        "aria-label": "İş günlüğü",
      },
      logPlaceholder || logLines.join("\n")
    );
    const consoleNode = el(
      "div",
      { class: "console" },
      el(
        "div",
        { class: "console-bar" },
        el("span", { class: "console-dots", "aria-hidden": "true" }, el("i"), el("i"), el("i")),
        el("span", { class: "console-title" }, "CANLI GÜNLÜK"),
        el("span", { class: `console-badge${live ? " is-live" : ""}` }, live ? "izleniyor" : "tamamlandı")
      ),
      logPre
    );

    clear(detail);
    detail.dataset.jobId = job.id;
    detail.append(head, chips, progressNode, jobResultCard(job), stats, consoleNode);
    if (logLoaded) {
      if (sameJobLog && !stickToBottom) logPre.scrollTop = oldLogScrollTop;
      else logPre.scrollTop = logPre.scrollHeight;
    }
    if (activeFocusKey) {
      const target = detail.querySelector(`[data-focus-key="${activeFocusKey}"]`);
      if (target && !target.disabled) target.focus({ preventScroll: true });
    }
  }

  async function fetchSelectedLog() {
    const jobId = ui.jobId;
    if (!jobId) return;
    if (ui.logInFlightJobId === jobId && logController) return;
    if (logController) logController.abort();
    const controller = new AbortController();
    logController = controller;
    ui.logInFlightJobId = jobId;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, 6000);
    try {
      const response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/log`, {
        cache: "no-store",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`Sunucu hatası (${response.status})`);
      const data = await response.json();
      if (ui.jobId !== jobId) return;
      const lines = Array.isArray(data.lines) ? data.lines : [];
      const key = `${jobId}|${lines.length}|${lines[lines.length - 1] || ""}`;
      ui.logErrorFor = null;
      if (ui.logJobId === jobId && ui.logKey === key) return;
      ui.logJobId = jobId;
      ui.logLines = lines;
      ui.logKey = key;
      const currentJob = state.jobs.find((job) => job.id === jobId) || null;
      if (currentJob) renderJobDetail(currentJob);
    } catch (error) {
      if (error && error.name === "AbortError" && !timedOut) return;
      if (ui.jobId === jobId) {
        ui.logErrorFor = jobId;
        const currentJob = state.jobs.find((job) => job.id === jobId) || null;
        if (currentJob) renderJobDetail(currentJob);
      }
    } finally {
      clearTimeout(timer);
      if (logController === controller) {
        logController = null;
        ui.logInFlightJobId = null;
      }
    }
  }

  async function cancelJob(job) {
    if (ui.cancelling.has(job.id)) return;
    ui.cancelling.add(job.id);
    renderJobDetail(job);
    try {
      await apiRequest("POST", `/api/jobs/${encodeURIComponent(job.id)}/cancel`);
      showToast("info", "İptal isteği gönderildi", "İşçi süreci sonlanınca durum güncellenecek.", 3500);
      await refreshState({ fresh: true });
    } catch (error) {
      showToast("error", "İş iptal edilemedi", error.message);
    } finally {
      ui.cancelling.delete(job.id);
      const current = state.jobs.find((item) => item.id === job.id);
      if (current && ui.jobId === current.id) renderJobDetail(current);
    }
  }

  async function retryJob(job) {
    if (ui.retrying.has(job.id)) return;
    ui.retrying.add(job.id);
    renderJobDetail(job);
    try {
      const response = await apiRequest("POST", `/api/jobs/${encodeURIComponent(job.id)}/retry`);
      resetLogStateFor(response.job.id);
      await refreshState({ fresh: true });
      showToast("success", "Yeni iş sıraya alındı", "Aynı hedef ve ayarlarla tekrar denenecek.", 3500);
    } catch (error) {
      showToast("error", "İş yeniden başlatılamadı", error.message, 6000);
    } finally {
      ui.retrying.delete(job.id);
      renderJobs();
    }
  }

  function toggleReveal(jobId) {
    if (ui.reveal.has(jobId)) ui.reveal.delete(jobId);
    else ui.reveal.add(jobId);
    if (ui.view === "desk") {
      const job = state.jobs.find((item) => item.id === ui.jobId);
      if (job) renderJobDetail(job);
    }
    if (ui.view === "vault") renderVault();
  }

  async function copyKey(job) {
    const ok = await copyText(job.key);
    if (ok) showToast("success", "Parola kopyalandı", `${networkDisplayName(job)} için sonuç panoya alındı.`, 2800);
    else showToast("error", "Kopyalanamadı", "Tarayıcı pano erişimine izin vermedi. Parolayı gösterip elle seçebilirsin.");
  }

  async function deleteJob(job) {
    const confirmed = await askConfirm({
      title: "İş kaydı silinsin mi?",
      text: `${networkDisplayName(job)} için bu iş kaydı, günlüğü${isFound(job) ? " ve bulunan parola" : ""} kalıcı olarak silinecek.`,
      confirmLabel: "Sil",
    });
    if (!confirmed) return;
    try {
      await apiRequest("DELETE", `/api/jobs/${encodeURIComponent(job.id)}`);
      if (ui.jobId === job.id) {
        ui.jobId = null;
        ui.logJobId = null;
        ui.logLines = [];
        ui.logKey = "";
      }
      await refreshState({ fresh: true });
      showToast("success", "İş silindi", "", 2500);
    } catch (error) {
      showToast("error", "İş silinemedi", error.message);
    }
  }

  // ------------------------------------------------------------------ bulunanlar

  function renderVault() {
    const list = $("#vault-list");
    const empty = $("#vault-empty");
    clear(list);
    const found = foundJobs();
    empty.hidden = found.length > 0;
    list.hidden = found.length === 0;
    const exportBtn = $("#btn-export-results");
    if (exportBtn) exportBtn.disabled = found.length === 0;
    if (!found.length) return;

    for (const job of found) {
      const revealed = ui.reveal.has(job.id);
      const hiddenText = "•".repeat(Math.min(Math.max(job.key.length, 8), 16));
      const keyNode = el("code", { class: revealed ? "" : "is-hidden" }, revealed ? job.key : hiddenText);
      const toggleBtn = el(
        "button",
        {
          class: "btn btn-secondary btn-small",
          type: "button",
          "aria-label": `${networkDisplayName(job)} parolasını ${revealed ? "gizle" : "göster"}`,
          on: { click: () => toggleReveal(job.id) },
        },
        icon(revealed ? "eye-off" : "eye", 14),
        revealed ? "Gizle" : "Göster"
      );
      const copyBtn = el(
        "button",
        {
          class: "btn btn-primary btn-small",
          type: "button",
          "aria-label": `${networkDisplayName(job)} parolasını kopyala`,
          on: { click: () => copyKey(job) },
        },
        icon("copy", 14),
        "Kopyala"
      );
      const metaParts = [
        el("span", {}, icon("file", 12), job.capture_name || "yakalama"),
        el("span", {}, icon("terminal", 12), methodLabel(job)),
        el(
          "span",
          {},
          icon(job.mode === "mask" ? "hash" : "library", 12),
          job.mode === "mask" ? "Maske" : job.rule_label ? `Kural: ${job.rule_label}` : "Kelime listesi"
        ),
      ];
      list.append(
        el(
          "article",
          { class: "vault-card" },
          el(
            "div",
            { class: "vault-top" },
            el("div", { class: "vault-icon" }, icon("key", 18)),
            el(
              "div",
              { class: "vault-main" },
              el("div", { class: "vault-ssid", title: networkDisplayName(job) }, networkDisplayName(job)),
              el("div", { class: "vault-bssid" }, job.bssid || "—")
            ),
            el("span", { class: "vault-date", title: formatFullDate(job.finished_at) }, formatWhen(job.finished_at))
          ),
          el("div", { class: "vault-key" }, keyNode),
          el("div", { class: "vault-meta" }, ...metaParts),
          el("div", { class: "vault-actions" }, toggleBtn, copyBtn)
        )
      );
    }
  }

  function exportResults() {
    const found = foundJobs();
    if (!found.length) {
      showToast("info", "Dışa aktarılacak sonuç yok", "");
      return;
    }
    const payload = {
      exported_at: new Date().toISOString(),
      application: "Handshake Lab",
      version: state.version,
      results: found.map((job) => ({
        job_id: job.id,
        essid: job.essid || "",
        bssid: job.bssid || "",
        key: job.key,
        capture_name: job.capture_name || "",
        method: job.method,
        mode: job.mode,
        finished_at: job.finished_at,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = el("a", { href: url, download: "handshake-lab-sonuclari.json" });
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    showToast("success", "Sonuçlar indirildi", `${found.length} parola JSON dosyasına yazıldı.`, 3500);
  }

  // ------------------------------------------------------------------ listeler

  function renderLists() {
    const wordlists = state.wordlists;
    const rules = state.rules;
    $("#wordlists-count-pill").textContent = `${wordlists.length} liste`;
    $("#rules-count-pill").textContent = `${rules.length} kural`;
    renderWordlistManager(wordlists);
    renderRuleManager(rules);
  }

  function renderWordlistManager(wordlists) {
    const list = $("#wordlist-manager-list");
    clear(list);
    if (!wordlists.length) {
      list.append(
        el(
          "div",
          { class: "library-empty" },
          icon("library", 26),
          el("strong", {}, "Kelime listesi bulunamadı"),
          el("span", {}, "Kali'de hazır bir liste kurmak için terminale şunu yaz:"),
          el("code", {}, "sudo apt install -y wordlists")
        )
      );
      return;
    }
    const uploaded = wordlists.filter((item) => item.source === "uploaded");
    const system = wordlists.filter((item) => item.source !== "uploaded");
    const activeRefs = activeJobReferences();
    [...uploaded, ...system].forEach((item) => {
      const isSystem = item.source === "system";
      const inUse = activeRefs.wordlists.has(item.id);
      const meta = el(
        "div",
        { class: "library-meta" },
        el("span", { class: isSystem ? "source-system" : "source-uploaded" }, isSystem ? "Sistem" : "Yükledin"),
        el("span", {}, item.size_label || formatBytes(item.size)),
        ...(item.compressed ? [el("span", { class: "library-badge-auto" }, "otomatik açılır")] : [])
      );
      const actions = el("div", { class: "library-actions" });
      if (!isSystem) {
        actions.append(
          el(
            "button",
            {
              class: "icon-btn is-danger",
              type: "button",
              "aria-label": `${wordlistDisplayName(item)} kelime listesini sil`,
              title: inUse ? "Etkin bir iş bu listeyi kullanıyor; önce işi iptal et." : "Kelime listesini sil",
              disabled: inUse,
              on: { click: () => deleteWordlist(item) },
            },
            icon("trash", 15)
          )
        );
      }
      list.append(
        el(
          "div",
          { class: `library-item ${isSystem ? "is-system" : "is-uploaded"}` },
          el("div", { class: "library-icon" }, icon(isSystem ? "library" : "file", 16)),
          el(
            "div",
            { class: "library-main" },
            el("div", { class: "library-name", title: wordlistDisplayName(item) }, wordlistDisplayName(item)),
            meta
          ),
          actions
        )
      );
    });
  }

  function renderRuleManager(rules) {
    const list = $("#rule-manager-list");
    clear(list);
    if (!rules.length) {
      list.append(
        el(
          "div",
          { class: "library-empty" },
          icon("hash", 26),
          el("strong", {}, "Kural dosyası bulunamadı"),
          el("span", {}, "Hashcat'in hazır kuralları genelde /usr/share/hashcat/rules altındadır. İstersen kendi .rule dosyanı yükle.")
        )
      );
      return;
    }
    const uploaded = rules.filter((item) => item.source === "uploaded");
    const system = rules.filter((item) => item.source !== "uploaded");
    const activeRefs = activeJobReferences();
    [...uploaded, ...system].forEach((item) => {
      const isSystem = item.source === "system";
      const inUse = activeRefs.rules.has(item.id);
      const actions = el("div", { class: "library-actions" });
      if (!isSystem) {
        actions.append(
          el(
            "button",
            {
              class: "icon-btn is-danger",
              type: "button",
              "aria-label": `${ruleDisplayName(item)} kuralını sil`,
              title: inUse ? "Etkin bir iş bu kuralı kullanıyor; önce işi iptal et." : "Kuralı sil",
              disabled: inUse,
              on: { click: () => deleteRule(item) },
            },
            icon("trash", 15)
          )
        );
      }
      list.append(
        el(
          "div",
          { class: `library-item ${isSystem ? "is-system" : "is-uploaded"}` },
          el("div", { class: "library-icon" }, icon("hash", 16)),
          el(
            "div",
            { class: "library-main" },
            el("div", { class: "library-name", title: ruleDisplayName(item) }, ruleDisplayName(item)),
            el(
              "div",
              { class: "library-meta" },
              el("span", { class: isSystem ? "source-system" : "source-uploaded" }, isSystem ? "Sistem" : "Yükledin"),
              el("span", {}, item.size_label || formatBytes(item.size))
            )
          ),
          actions
        )
      );
    });
  }

  async function deleteWordlist(item) {
    const confirmed = await askConfirm({
      title: "Kelime listesi silinsin mi?",
      text: `“${wordlistDisplayName(item)}” uygulamanın veri klasöründen silinecek.`,
      confirmLabel: "Sil",
    });
    if (!confirmed) return;
    try {
      await apiRequest("DELETE", `/api/wordlists/${encodeURIComponent(item.id)}`);
      if (form.wordlistId === item.id) form.wordlistId = "";
      await refreshState({ fresh: true });
      showToast("success", "Kelime listesi silindi", "", 2600);
    } catch (error) {
      showToast("error", "Kelime listesi silinemedi", error.message, 6000);
    }
  }

  async function deleteRule(item) {
    const confirmed = await askConfirm({
      title: "Kural dosyası silinsin mi?",
      text: `“${ruleDisplayName(item)}” uygulamanın veri klasöründen silinecek.`,
      confirmLabel: "Sil",
    });
    if (!confirmed) return;
    try {
      await apiRequest("DELETE", `/api/rules/${encodeURIComponent(item.id)}`);
      if (form.ruleId === item.id) form.ruleId = "";
      await refreshState({ fresh: true });
      showToast("success", "Kural silindi", "", 2600);
    } catch (error) {
      showToast("error", "Kural silinemedi", error.message, 6000);
    }
  }

  // ------------------------------------------------------------------ sistem

  function renderSystem() {
    const tools = state.tools || {};
    const readiness = systemReadyState();
    const banner = $("#system-banner");
    clear(banner);
    banner.classList.toggle("is-warn", !readiness.anyReady);
    const missing = TOOL_KEYS.filter((key) => !tools[key]?.available).map((key) => tools[key]?.name || key);
    const bannerTitle = readiness.allReady
      ? "Tüm araçlar hazır"
      : readiness.anyReady
        ? "Kırma motoru hazır, bazı araçlar eksik"
        : "Kurulum gerekiyor";
    let bannerText;
    if (readiness.allReady) {
      bannerText = "Aircrack-ng, Hashcat ve hcxpcapngtool kullanılabilir. Yakalama yükleyip hemen başlayabilirsin.";
    } else if (readiness.anyReady && !readiness.aircrack && readiness.hashcat) {
      bannerText = readiness.hcx
        ? "HC22000 dosyaları ve CAP dönüştürme kullanılabilir. CPU kelime listesi için aircrack-ng isteğe bağlı."
        : "HC22000 dosyaları Hashcat ile denenebilir; CAP/PCAP dönüştürmek için hcxpcapngtool eksik.";
    } else if (readiness.anyReady) {
      bannerText = `Şu an kullanılabilir bir motor var. Eksik araçlar: ${missing.join(", ")}. Tam yetenek için aşağıdaki komutları çalıştırabilirsin.`;
    } else {
      bannerText = "Kırma araçları bulunamadı. Aşağıdaki komutları Kali terminalinde çalıştır, sonra “Yeniden tara”ya bas.";
    }
    banner.append(
      el("div", { class: "system-banner-icon" }, icon(readiness.anyReady ? "check" : "alert", 19)),
      el("div", {}, el("h2", {}, bannerTitle), el("p", {}, bannerText))
    );

    const grid = $("#tool-grid");
    clear(grid);
    const iconNames = { aircrack: "terminal", hashcat: "bolt", hcxpcapngtool: "refresh" };
    for (const key of TOOL_KEYS) {
      const tool = tools[key] || { name: key, available: false };
      const available = Boolean(tool.available);
      const meta = el("div", { class: "tool-meta" });
      if (available) {
        meta.append(
          el("span", { class: "tool-version" }, tool.version ? `sürüm ${tool.version}` : "sürüm bilgisi alınamadı"),
          el("code", { class: "tool-path" }, tool.path || tool.executable || "")
        );
      } else {
        meta.append(
          el(
            "div",
            { class: "tool-hint" },
            "Kurulum komutu: ",
            el("code", {}, tool.install_hint || `sudo apt install -y ${tool.name || key}`)
          )
        );
      }
      grid.append(
        el(
          "article",
          { class: "tool-card" },
          el(
            "div",
            { class: "tool-top" },
            el("div", { class: "tool-icon" }, icon(iconNames[key] || "terminal", 17)),
            el("span", { class: `soft-pill ${available ? "soft-pill-ok" : "soft-pill-danger"}` }, available ? "Hazır" : "Eksik")
          ),
          el("div", { class: "tool-name" }, tool.name || key),
          el(
            "p",
            { class: "tool-role" },
            tool.role ||
              (key === "aircrack"
                ? "CPU üzerinde WPA/WPA2 el sıkışması ve PMKID kelime listesi denemesi"
                : key === "hashcat"
                  ? "GPU/CPU üzerinde 22000 formatı, kural ve maske desteği"
                  : "CAP/PCAP/PCAPNG dosyalarını Hashcat 22000 formatına dönüştürür")
          ),
          meta
        )
      );
    }
    const dataDirNode = $("#system-data-dir");
    if (dataDirNode) dataDirNode.textContent = state.data_dir || "—";
    const versionNode = $("#version-line");
    if (versionNode) {
      versionNode.textContent = `Handshake Lab v${state.version || "1.0.0"} · yerel API 127.0.0.1:${state.port || "8765"} · ${state.data_dir || ""}`;
    }
  }

  async function refreshSystem() {
    if (ui.systemBusy) return;
    ui.systemBusy = true;
    const button = $("#btn-refresh-system");
    if (button) {
      button.disabled = true;
      const use = button.querySelector("use");
      if (use) use.setAttribute("href", "#i-refresh");
    }
    try {
      const payload = await apiRequest("POST", "/api/catalog/refresh");
      applyState(payload);
      showToast("success", "Sistem yeniden tarandı", "Araçlar ve listeler güncellendi.", 3000);
    } catch (error) {
      showToast("error", "Yeniden tarama başarısız", error.message);
    } finally {
      ui.systemBusy = false;
      if (button) button.disabled = false;
    }
  }

  // ------------------------------------------------------------------ yükleme

  function beginUpload(label) {
    ui.uploadLock = true;
    const banner = $("#upload-banner");
    banner.hidden = false;
    $("#upload-label").textContent = label;
    updateUploadProgress(0);
  }

  function updateUploadProgress(percent) {
    const value = Math.max(0, Math.min(100, Number(percent) || 0));
    $("#upload-percent").textContent = `${Math.round(value)}%`;
    $("#upload-bar-fill").style.width = `${value}%`;
  }

  function endUpload() {
    ui.uploadLock = false;
    $("#upload-banner").hidden = true;
    updateUploadProgress(0);
  }

  function xhrUpload(url, file) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", url, true);
      xhr.setRequestHeader("X-Handshake-Lab", "1");
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && event.total > 0) {
          updateUploadProgress((event.loaded / event.total) * 100);
        }
      };
      xhr.onload = () => {
        let data = null;
        try {
          data = JSON.parse(xhr.responseText);
        } catch (error) {
          data = null;
        }
        if (xhr.status >= 200 && xhr.status < 300 && data) resolve(data);
        else {
          const message =
            data?.error ||
            (xhr.status === 413
              ? "Dosya izin verilen boyuttan büyük."
              : `Yükleme başarısız oldu (HTTP ${xhr.status || "?"}).`);
          reject(Object.assign(new Error(message), { status: xhr.status, code: data?.code || "upload_error" }));
        }
      };
      xhr.onerror = () => reject(new Error("Yükleme sırasında bağlantı kesildi."));
      xhr.onabort = () => reject(new Error("Yükleme iptal edildi."));
      xhr.send(file);
    });
  }

  function fileExtension(name) {
    const value = String(name || "").toLowerCase();
    const index = value.lastIndexOf(".");
    return index >= 0 ? value.slice(index) : "";
  }

  function validateFileForUpload(file, kind) {
    if (!file) return "Dosya seçilmedi.";
    if (file.size <= 0) return "Dosya boş olamaz.";
    const ext = fileExtension(file.name);
    if (kind === "capture") {
      if (!CAPTURE_EXTS.includes(ext)) return "Yakalama .cap, .pcap, .pcapng, .hc22000 veya .22000 uzantılı olmalı.";
      if (file.size > state.limits.capture_bytes) return `Yakalama dosyası en fazla ${formatBytes(state.limits.capture_bytes)} olabilir.`;
    } else if (kind === "wordlist") {
      if (!WORDLIST_EXTS.includes(ext)) return "Kelime listesi .txt, .lst, .dict veya .gz uzantılı olmalı.";
      if (file.size > state.limits.wordlist_bytes) return `Kelime listesi yüklemesi en fazla ${formatBytes(state.limits.wordlist_bytes)} olabilir.`;
    } else if (kind === "rule") {
      if (!RULE_EXTS.includes(ext)) return "Kural dosyası .rule veya .txt uzantılı olmalı.";
      if (file.size > state.limits.rule_bytes) return `Kural dosyası en fazla ${formatBytes(state.limits.rule_bytes)} olabilir.`;
    }
    return "";
  }

  async function uploadCaptureFile(file) {
    if (ui.uploadLock) {
      showToast("info", "Başka bir yükleme sürüyor", "Lütfen mevcut yüklemenin bitmesini bekle.");
      return;
    }
    const problem = validateFileForUpload(file, "capture");
    if (problem) {
      showToast("error", "Yakalama eklenemedi", problem);
      return;
    }
    beginUpload(`Yakalama yükleniyor · ${file.name}`);
    try {
      const response = await xhrUpload(`/api/captures/upload?filename=${encodeURIComponent(file.name)}`, file);
      const duplicate = Boolean(response.duplicate);
      const capture = response.capture;
      endUpload();
      if (duplicate) showToast("info", "Bu yakalama zaten kütüphanede", "Mevcut kayıt seçildi.", 3200);
      else showToast("success", "Yakalama eklendi", "Şimdi ağları ve el sıkışma bilgilerini çıkarıyorum.", 3000);
      await refreshState({ fresh: true });
      chooseCapture(capture.id, { preferNetworkIndex: null });
      if (!duplicate || !capture.analysis?.ok || !capture.networks?.length) {
        await analyzeCapture(capture.id, { fromUpload: true });
      } else {
        showToast("info", "Analiz sonucu hazır", capture.analysis?.message || "", 3500);
      }
    } catch (error) {
      endUpload();
      showToast("error", "Yakalama yüklenemedi", error.message, 6500);
    } finally {
      endUpload();
    }
  }

  async function analyzeCapture(captureId, { fromUpload = false } = {}) {
    if (ui.analyzing.has(captureId)) return;
    ui.analyzing.add(captureId);
    renderCaptures();
    if (ui.captureId === captureId) renderAttackForm();
    try {
      const response = await apiRequest("POST", `/api/captures/${encodeURIComponent(captureId)}/analyze`);
      ui.analyzing.delete(captureId);
      await refreshState({ fresh: true });
      const capture = state.captures.find((item) => item.id === captureId);
      if (capture) {
        const firstUsable = capture.networks.findIndex((network) => network.usable);
        if (fromUpload || ui.captureId === captureId || !ui.captureId) {
          chooseCapture(captureId, { preferNetworkIndex: firstUsable >= 0 ? firstUsable : 0 });
        }
        const analysis = capture.analysis || response.capture?.analysis || {};
        if (analysis.ok) {
          const usable = capture.networks.filter((network) => network.usable).length;
          showToast(
            "success",
            usable > 0 ? `${usable} kullanılabilir hedef bulundu` : "Analiz tamamlandı",
            analysis.message || "",
            usable > 0 ? 3800 : 5500
          );
        } else {
          showToast("error", "Analiz tamamlanamadı", analysis.message || "Yakalamada ağ bulunamadı.", 6500);
        }
      }
    } catch (error) {
      ui.analyzing.delete(captureId);
      showToast("error", "Analiz başarısız", error.message, 6500);
      await refreshState({ fresh: true });
    } finally {
      ui.analyzing.delete(captureId);
      renderCaptures();
      renderAttackForm();
    }
  }

  async function uploadWordlistFile(file) {
    if (ui.uploadLock) {
      showToast("info", "Başka bir yükleme sürüyor", "Lütfen mevcut yüklemenin bitmesini bekle.");
      return;
    }
    const problem = validateFileForUpload(file, "wordlist");
    if (problem) {
      showToast("error", "Kelime listesi eklenemedi", problem);
      return;
    }
    beginUpload(`Kelime listesi yükleniyor · ${file.name}`);
    try {
      const response = await xhrUpload(`/api/wordlists/upload?filename=${encodeURIComponent(file.name)}`, file);
      endUpload();
      await refreshState({ fresh: true });
      if (response.wordlist?.id && state.wordlists.some((item) => item.id === response.wordlist.id)) {
        form.wordlistId = response.wordlist.id;
      }
      renderAttackForm();
      const label = wordlistDisplayName(response.wordlist);
      showToast(
        "success",
        response.duplicate ? "Bu kelime listesi zaten ekli" : "Kelime listesi eklendi",
        label ? `${label} kullanıma hazır.` : "",
        3600
      );
    } catch (error) {
      endUpload();
      showToast("error", "Kelime listesi yüklenemedi", error.message, 6500);
    } finally {
      endUpload();
    }
  }

  async function uploadRuleFile(file) {
    if (ui.uploadLock) {
      showToast("info", "Başka bir yükleme sürüyor", "Lütfen mevcut yüklemenin bitmesini bekle.");
      return;
    }
    const problem = validateFileForUpload(file, "rule");
    if (problem) {
      showToast("error", "Kural eklenemedi", problem);
      return;
    }
    beginUpload(`Kural dosyası yükleniyor · ${file.name}`);
    try {
      const response = await xhrUpload(`/api/rules/upload?filename=${encodeURIComponent(file.name)}`, file);
      endUpload();
      await refreshState({ fresh: true });
      if (response.rule?.id && state.rules.some((item) => item.id === response.rule.id)) {
        form.ruleId = response.rule.id;
      }
      renderAttackForm();
      const label = ruleDisplayName(response.rule);
      showToast(
        "success",
        response.duplicate ? "Bu kural zaten ekli" : "Kural eklendi",
        label ? `${label} Hashcat kelime listesi modunda seçilebilir.` : "",
        3600
      );
    } catch (error) {
      endUpload();
      showToast("error", "Kural yüklenemedi", error.message, 6500);
    } finally {
      endUpload();
    }
  }

  // ------------------------------------------------------------------ silme ve onay

  function askConfirm({ title, text, confirmLabel = "Sil" }) {
    const dialog = $("#confirm-dialog");
    if (!dialog) return Promise.resolve(false);
    if (dialog.open) return Promise.resolve(false);
    $("#confirm-title").textContent = title || "Emin misin?";
    $("#confirm-text").textContent = text || "";
    $("#confirm-ok").textContent = confirmLabel;
    if (typeof dialog.showModal !== "function") {
      return Promise.resolve(window.confirm(`${title}\n\n${text}`));
    }
    return new Promise((resolve) => {
      const onClose = () => {
        dialog.removeEventListener("close", onClose);
        resolve(dialog.returnValue === "ok");
      };
      dialog.returnValue = "";
      dialog.addEventListener("close", onClose);
      dialog.showModal();
    });
  }

  async function deleteCapture(capture) {
    const confirmed = await askConfirm({
      title: "Yakalama silinsin mi?",
      text: `“${capture.name}” ve bu yakalamadan üretilen dönüştürme dosyaları kaldırılacak. Geçmiş iş kayıtları korunur.`,
      confirmLabel: "Sil",
    });
    if (!confirmed) return;
    try {
      await apiRequest("DELETE", `/api/captures/${encodeURIComponent(capture.id)}`);
      if (ui.captureId === capture.id) {
        ui.captureId = null;
        ui.networkIndex = 0;
      }
      await refreshState({ fresh: true });
      showToast("success", "Yakalama silindi", "", 2600);
    } catch (error) {
      showToast("error", "Yakalama silinemedi", error.message, 6500);
    }
  }

  // ------------------------------------------------------------------ iş başlatma

  async function startJob() {
    if (ui.starting) return;
    const capture = getSelectedCapture();
    const network = getSelectedNetwork();
    if (!capture || !network || !network.usable) return;
    ensureFormDefaults();
    if (form.mode === "mask") {
      const analysis = maskAnalysis(form.mask);
      if (analysis.error) {
        showToast("error", "Maske geçersiz", analysis.error);
        return;
      }
      form.mask = analysis.mask;
    }
    const payload = {
      capture_id: capture.id,
      bssid: network.bssid,
      essid: network.essid,
      method: form.method,
      mode: form.mode,
    };
    if (form.mode === "mask") {
      payload.mask = form.mask;
    } else {
      payload.wordlist_id = form.wordlistId || null;
      if (form.ruleId && resolveChosenMethod("wordlist") === "hashcat") payload.rule_id = form.ruleId;
    }
    ui.starting = true;
    updateFormSummary();
    try {
      const response = await apiRequest("POST", "/api/jobs", payload);
      resetLogStateFor(response.job.id);
      await refreshState({ fresh: true });
      showToast(
        "success",
        "İş sıraya alındı",
        `${networkDisplayName(network)} · ${methodLabel(response.job)} · ${
          response.job.mode === "mask" ? "maske" : response.job.wordlist_label || "kelime listesi"
        }`,
        3500
      );
      const jobsPanel = $("#jobs-panel");
      if (jobsPanel) {
        jobsPanel.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
      }
    } catch (error) {
      showToast("error", "İş başlatılamadı", error.message, 6500);
    } finally {
      ui.starting = false;
      updateFormSummary();
    }
  }

  // ------------------------------------------------------------------ bildirim, pano, görünüm

  async function copyText(text) {
    const value = String(text ?? "");
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        return true;
      }
    } catch (error) {
      // Pano API'si engellendiyse aşağıdaki geri dönüş denenir.
    }
    try {
      const textarea = el("textarea", { readonly: true, style: "position:fixed;left:-9999px;top:0" });
      textarea.value = value;
      document.body.append(textarea);
      textarea.focus();
      textarea.select();
      const ok = document.execCommand("copy");
      textarea.remove();
      return ok;
    } catch (error) {
      return false;
    }
  }

  function showToast(type, title, message = "", duration = 4200) {
    const region = $("#toast-region");
    if (!region) return;
    const iconName = type === "success" ? "check" : type === "error" ? "alert" : "info";
    const text = message ? `${title}: ${message}` : title;
    const node = el(
      "div",
      { class: `toast toast-${type}`, role: type === "error" ? "alert" : "status" },
      el("span", { class: "toast-icon" }, icon(iconName, 13)),
      el("span", { class: "toast-message" }, text),
      el(
        "button",
        { class: "toast-close", type: "button", "aria-label": "Bildirimi kapat" },
        icon("x", 13)
      )
    );
    const close = () => {
      if (!node.isConnected) return;
      node.classList.add("is-leaving");
      setTimeout(() => node.remove(), 240);
    };
    node.querySelector(".toast-close").addEventListener("click", close);
    region.append(node);
    while (region.children.length > 4) region.firstElementChild.remove();
    const ttl = duration || (type === "error" ? 6500 : 4200);
    setTimeout(close, ttl);
  }

  function setView(view, { updateHash = true, scroll = true, focus = true } = {}) {
    const nextView = VIEWS.includes(view) ? view : "desk";
    ui.view = nextView;
    for (const section of $$("[data-view-panel]")) {
      const active = section.dataset.viewPanel === nextView;
      section.hidden = !active;
      section.classList.toggle("is-active", active);
    }
    for (const button of $$(".nav-link")) {
      const active = button.dataset.view === nextView;
      button.classList.toggle("is-active", active);
      if (active) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    for (const button of $$(".mobile-nav-link")) {
      const active = button.dataset.view === nextView;
      button.classList.toggle("is-active", active);
      if (active) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    if (updateHash) {
      try {
        history.replaceState(null, "", `${location.pathname}${location.search}#${nextView}`);
      } catch (error) {
        // Dosya üzerinden açıldıysa hash güncellenemeyebilir; görünüm yine de değişir.
      }
    }
    if (nextView === "vault") renderVault();
    if (nextView === "lists") renderLists();
    if (nextView === "system") renderSystem();
    if (nextView === "desk") {
      renderCaptures();
      renderAttackForm();
      renderJobs();
    }
    if (scroll) window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
    if (focus) {
      const heading = document.getElementById(VIEW_HEADINGS[nextView]);
      if (heading) {
        heading.setAttribute("tabindex", "-1");
        heading.focus({ preventScroll: true });
      }
    }
  }

  // ------------------------------------------------------------------ olay bağlama

  function bindStaticEvents() {
    const openCapturePicker = () => {
      const input = $("#capture-input");
      input.value = "";
      input.click();
    };
    $("#btn-upload-capture").addEventListener("click", openCapturePicker);
    $("#btn-capture-secondary").addEventListener("click", openCapturePicker);
    $("#btn-empty-upload").addEventListener("click", openCapturePicker);
    $("#drop-hint").addEventListener("click", openCapturePicker);
    $("#drop-hint").addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openCapturePicker();
      }
    });
    $("#capture-input").addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) uploadCaptureFile(file);
      event.target.value = "";
    });

    const capturePanel = $("#captures-panel");
    capturePanel.addEventListener("dragover", (event) => {
      if (!event.dataTransfer || !Array.from(event.dataTransfer.types || []).includes("Files")) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
      capturePanel.classList.add("is-dragging");
    });
    capturePanel.addEventListener("dragleave", (event) => {
      if (!capturePanel.contains(event.relatedTarget)) capturePanel.classList.remove("is-dragging");
    });
    capturePanel.addEventListener("drop", (event) => {
      event.preventDefault();
      capturePanel.classList.remove("is-dragging");
      const file = event.dataTransfer?.files?.[0];
      if (file) uploadCaptureFile(file);
    });

    const methodSegment = $("#method-segment");
    methodSegment.addEventListener("click", (event) => {
      const button = event.target.closest("[data-method]");
      if (!button || button.disabled) return;
      const method = button.dataset.method;
      form.method = method;
      if (form.mode === "wordlist") form.wordlistMethod = method;
      if (method === "aircrack" && form.mode === "mask") {
        form.mode = "wordlist";
        form.wordlistMethod = method;
      }
      renderAttackForm();
    });
    const modeSegment = $("#mode-segment");
    modeSegment.addEventListener("click", (event) => {
      const button = event.target.closest("[data-mode]");
      if (!button || button.disabled) return;
      const mode = button.dataset.mode;
      if (mode === form.mode) return;
      if (mode === "mask") {
        const capture = getSelectedCapture();
        const network = getSelectedNetwork();
        const availability = getEngineAvailability(capture, network);
        if (!availability.hashcat) {
          showToast("error", "Maske modu kullanılamıyor", "Önce Hashcat'i (CAP dosyaları için hcxpcapngtool ile) kur.");
          return;
        }
        if (form.mode === "wordlist") form.wordlistMethod = form.method;
        form.mode = "mask";
        form.method = "hashcat";
        if (!form.mask) form.mask = "?d?d?d?d?d?d?d?d";
      } else {
        form.mode = "wordlist";
        form.method = form.wordlistMethod || "auto";
      }
      renderAttackForm();
      if (mode === "mask") {
        const input = $("#mask-input");
        if (input) {
          input.focus();
          input.setSelectionRange(input.value.length, input.value.length);
        }
      }
    });
    $("#wordlist-select").addEventListener("change", (event) => {
      form.wordlistId = event.target.value;
      renderWordlistHint();
      updateFormSummary();
    });
    $("#rule-select").addEventListener("change", (event) => {
      form.ruleId = event.target.value;
      updateFormSummary();
    });
    $("#mask-input").addEventListener("input", (event) => {
      form.mask = event.target.value;
      updateFormSummary();
    });
    $("#mask-field .preset-row").addEventListener("click", (event) => {
      const chip = event.target.closest("[data-mask]");
      if (!chip) return;
      form.mask = chip.dataset.mask;
      const input = $("#mask-input");
      input.value = form.mask;
      input.focus();
      updateFormSummary();
    });
    $("#attack-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const button = $("#btn-start");
      if (button.disabled) return;
      startJob();
    });

    $("#offline-retry").addEventListener("click", () => refreshState({ fresh: true }));
    $("#btn-export-results").addEventListener("click", exportResults);
    $("#btn-refresh-system").addEventListener("click", refreshSystem);
    $("#btn-copy-data-dir").addEventListener("click", async () => {
      const ok = await copyText(state.data_dir || "");
      if (ok) showToast("success", "Veri klasörü yolu kopyalandı", "", 2600);
      else showToast("error", "Kopyalanamadı", "Yolu elle seçebilirsin.");
    });

    const openWordlistPicker = () => {
      const input = $("#wordlist-input");
      input.value = "";
      input.click();
    };
    const openRulePicker = () => {
      const input = $("#rule-input");
      input.value = "";
      input.click();
    };
    $("#btn-upload-wordlist").addEventListener("click", openWordlistPicker);
    $("#btn-upload-rule").addEventListener("click", openRulePicker);
    $("#wordlist-input").addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) uploadWordlistFile(file);
      event.target.value = "";
    });
    $("#rule-input").addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) uploadRuleFile(file);
      event.target.value = "";
    });

    document.addEventListener("click", (event) => {
      const viewButton = event.target.closest("[data-view]");
      if (viewButton && viewButton.dataset.view) {
        setView(viewButton.dataset.view);
        return;
      }
      const gotoButton = event.target.closest("[data-goto]");
      if (gotoButton && gotoButton.dataset.goto) {
        setView(gotoButton.dataset.goto);
        return;
      }
      const copyButton = event.target.closest("[data-copy-text]");
      if (copyButton && copyButton.dataset.copyText) {
        copyText(copyButton.dataset.copyText).then((ok) => {
          if (ok) showToast("success", "Komut kopyalandı", "", 2500);
          else showToast("error", "Kopyalanamadı", "Komutu elle seçebilirsin.");
        });
      }
    });

    window.addEventListener("hashchange", () => {
      const view = location.hash.replace("#", "") || "desk";
      setView(VIEWS.includes(view) ? view : "desk", { updateHash: false, scroll: false });
    });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) refreshState();
    });
    setInterval(() => {
      if (!document.hidden) refreshState();
    }, 1200);
  }

  async function init() {
    bindStaticEvents();
    const initialView = location.hash.replace("#", "") || "desk";
    setView(VIEWS.includes(initialView) ? initialView : "desk", { updateHash: false, scroll: false, focus: false });
    await refreshState();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
