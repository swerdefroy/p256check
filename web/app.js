// p256check web UI. No framework, no build step.
// Security: every value coming from the analysis (certificate subjects,
// server inputs...) is inserted with textContent, never as HTML.
"use strict";

(() => {
  const S = window.P256_STRINGS;
  const $ = (id) => document.getElementById(id);
  const STATUS_ORDER = { non_conforme: 0, a_verifier: 1, erreur: 2, conforme: 3 };
  const STATUSES = ["non_conforme", "a_verifier", "erreur", "conforme"];

  const state = {
    report: null, // { checked_at, rules, chrome_root_store, summary, duplicates_ignored, sites }
    total: 0,
    running: false,
    controller: null,
    sort: { key: "chain", dir: 1 },
    shown: new Set(STATUSES),
    expanded: new Set(),
    aia: undefined, // from /api/info
  };

  // ---- DOM helpers -------------------------------------------------------

  function el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return e;
  }

  function formatDate(iso) {
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleDateString("fr-FR");
  }

  // Short key label for the chain pills: "P-256", "RSA 2048", "Ed25519".
  function shortKey(pk) {
    if (!pk) return "?";
    if (pk.curve) return pk.curve;
    if (pk.bits) return `${pk.algorithm} ${pk.bits}`;
    return pk.algorithm;
  }

  function keyLabel(pk) {
    if (!pk) return "";
    if (pk.curve) return `${pk.algorithm} ${pk.curve}`;
    if (pk.bits) return `${pk.algorithm} ${pk.bits} bits`;
    return pk.algorithm;
  }

  // ---- static texts and server facts ------------------------------------

  for (const node of document.querySelectorAll("[data-s]")) {
    node.textContent = S[node.dataset.s];
  }
  $("targets").placeholder = S.placeholder;

  function renderFacts(info) {
    const facts = $("facts");
    facts.replaceChildren();
    const add = (dt, dd) => facts.append(el("div", {}, el("dt", { text: dt }), el("dd", { text: dd })));
    add(S.deadline, `${formatDate(info.rules.deadline)} (${S.daysLeft(info.rules.days_left)})`);
    add(S.rootStore, S.rootStoreValue(info.chrome_root_store.version, formatDate(info.chrome_root_store.fetched_at)));
    if (info.aia !== undefined) state.aia = info.aia;
    if (state.aia !== undefined) add(S.aia, state.aia ? S.aiaOn : S.aiaOff);
  }

  fetch("/api/info").then((r) => r.json()).then(renderFacts).catch(() => {});

  // ---- analysis ----------------------------------------------------------

  function showError(msg) {
    const e = $("error");
    e.textContent = msg;
    e.hidden = !msg;
  }

  function setRunning(on) {
    state.running = on;
    $("run").disabled = on;
    $("cancel").hidden = !on;
    $("targets").readOnly = on;
    $("export-csv").disabled = on || !state.report;
    $("export-json").disabled = on || !state.report;
  }

  function updateProgress(finalText) {
    const done = state.report ? state.report.sites.length : 0;
    $("progress-wrap").hidden = false;
    $("progress").max = Math.max(state.total, 1);
    $("progress").value = done;
    $("progress-text").textContent = finalText || S.running(done, state.total);
  }

  async function analyze() {
    const text = $("targets").value;
    if (!text.trim()) {
      showError(S.emptyInput);
      return;
    }
    showError("");
    state.report = null;
    state.expanded.clear();
    state.controller = new AbortController();
    setRunning(true);

    let resp;
    try {
      resp = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets: text }),
        signal: state.controller.signal,
      });
    } catch (e) {
      setRunning(false);
      if (e.name !== "AbortError") showError(S.networkError);
      return;
    }
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      showError(body.error || `HTTP ${resp.status}`);
      setRunning(false);
      return;
    }

    try {
      await readStream(resp.body);
      updateProgress(S.finished(state.report ? state.report.sites.length : 0));
    } catch (e) {
      if (e.name === "AbortError") updateProgress(S.canceled);
      else showError(S.networkError);
    } finally {
      setRunning(false);
    }
  }

  async function readStream(body) {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (line) handleLine(JSON.parse(line));
      }
    }
  }

  let renderPending = false;
  function scheduleRender() {
    if (renderPending) return;
    renderPending = true;
    requestAnimationFrame(() => {
      renderPending = false;
      render();
    });
  }

  function handleLine(msg) {
    if (msg.type === "header") {
      state.report = Object.assign({}, msg.report, { sites: [], summary: {} });
      state.total = msg.total;
      renderFacts({ rules: msg.report.rules, chrome_root_store: msg.report.chrome_root_store });
      $("results").hidden = false;
    } else if (msg.type === "site") {
      state.report.sites.push(msg.site);
    } else if (msg.type === "done") {
      state.report.summary = msg.summary;
      state.report.sites.sort((a, b) => a.line - b.line);
    }
    updateProgress();
    scheduleRender();
  }

  // ---- table -------------------------------------------------------------

  // The chain column sorts by status first (worst first), then by the number
  // of forbidden CA keys.
  const COLUMNS = [
    { key: "site", label: () => S.col.site, value: (s) => s.input.toLowerCase() },
    { key: "chain", label: () => S.col.chain, value: (s) => (STATUS_ORDER[s.status] ?? 9) * 1000 - (s.forbidden_ca_count || 0) },
    { key: "root", label: () => S.col.root, value: (s) => (s.chain ? s.chain.root_status || "" : "~") },
  ];

  function renderHead() {
    const tr = $("thead");
    tr.replaceChildren();
    for (const col of COLUMNS) {
      const active = state.sort.key === col.key;
      const th = el("th", {
        scope: "col",
        class: col.num ? "num" : "",
        "aria-sort": active ? (state.sort.dir > 0 ? "ascending" : "descending") : "none",
      }, el("button", {
        type: "button",
        class: "sort",
        onclick: () => {
          state.sort = { key: col.key, dir: active ? -state.sort.dir : 1 };
          render();
        },
      }, col.label(), el("span", { class: "arrow", "aria-hidden": "true", text: active ? (state.sort.dir > 0 ? " ▲" : " ▼") : "" })));
      tr.append(th);
    }
  }

  function renderFilters() {
    const box = $("filters");
    box.replaceChildren();
    const counts = {};
    for (const s of state.report.sites) counts[s.status] = (counts[s.status] || 0) + 1;
    // Toggle buttons: aria-pressed carries the state for assistive
    // technologies; the look (filled vs. hollow and struck) for everyone else.
    for (const st of STATUSES) {
      const on = state.shown.has(st);
      box.append(el("button", {
        type: "button",
        id: `f-${st}`,
        class: `badge filter-toggle st-${st}${on ? "" : " off"}`,
        "aria-pressed": on ? "true" : "false",
        onclick: () => {
          if (state.shown.has(st)) state.shown.delete(st);
          else state.shown.add(st);
          render();
          $(`f-${st}`).focus();
        },
      },
      el("span", { class: "sym", "aria-hidden": "true", text: S.statusSymbol[st] }),
      " ", S.status[st], el("span", { class: "count", text: ` ${counts[st] || 0}` })));
    }
  }

  function render() {
    if (!state.report) return;
    renderHead();
    renderFilters();
    const col = COLUMNS.find((c) => c.key === state.sort.key);
    const sites = state.report.sites
      .filter((s) => state.shown.has(s.status))
      .sort((a, b) => {
        const va = col.value(a), vb = col.value(b);
        const c = va < vb ? -1 : va > vb ? 1 : a.line - b.line;
        return c * state.sort.dir;
      });
    const body = $("tbody");
    body.replaceChildren();
    for (const s of sites) body.append(...siteRows(s));
    $("empty").hidden = sites.length > 0 || state.report.sites.length === 0;
  }

  function siteRows(s) {
    const open = state.expanded.has(s.line);
    const detailId = `detail-${s.line}`;
    const toggle = el("button", {
      type: "button",
      class: "toggle",
      "aria-expanded": open ? "true" : "false",
      "aria-controls": detailId,
      "aria-label": `${open ? S.collapse : S.expand} ${s.input}`,
      onclick: () => {
        if (state.expanded.has(s.line)) state.expanded.delete(s.line);
        else state.expanded.add(s.line);
        render();
      },
    }, el("span", { "aria-hidden": "true", text: open ? "▾" : "▸" }));

    // The status stays readable without colour: symbol + hidden text.
    const siteCell = el("th", { scope: "row", class: "site" }, toggle,
      el("span", { class: `st-sym st-${s.status}`, title: S.status[s.status] },
        el("span", { "aria-hidden": "true", text: S.statusSymbol[s.status] || "·" }),
        el("span", { class: "visually-hidden", text: S.status[s.status] || s.status })),
      " ",
      el("span", { class: "input-text", text: s.input }),
      s.target && s.target !== s.input ? el("span", { class: "target", text: s.target }) : null);
    const root = s.chain ? (S.rootStatus[s.chain.root_status] || s.chain.root_status || "") : "";
    const row = el("tr", { class: `row st-${s.status}` },
      siteCell,
      el("td", { class: "chain-cell" }, chainPills(s)),
      el("td", { class: "root", text: root }));
    if (!open) return [row];
    return [row, el("tr", { class: "detail", id: detailId },
      el("td", { colspan: String(COLUMNS.length) }, siteDetail(s)))];
  }

  // One pill per CA certificate on the retained path, from the issuing CA to
  // the root, coloured and marked by the rule's verdict on its public key.
  // CA keys off the path that are forbidden are appended, dashed.
  function chainPills(s) {
    if (s.error) {
      return el("span", { class: "chain-error" },
        el("span", { "aria-hidden": "true", text: `${S.statusSymbol.erreur} ` }), s.error.message);
    }
    if (!s.chain) return null;
    const certs = new Map(s.chain.certificates.map((c) => [c.index, c]));
    const keys = (s.ca_keys || []).slice().sort((a, b) => a.cert_index - b.cert_index);
    const pill = (k, offPath) => {
      const c = certs.get(k.cert_index) || {};
      const cls = k.result === "interdite" ? "bad" : k.result === "inattendue" ? "warn" : "ok";
      const sym = cls === "bad" ? "✖" : cls === "warn" ? "?" : "";
      const name = c.subject_cn || c.subject || "";
      const verdict = S.keyResult[k.result] || k.result;
      return el("li", {
        class: `pill pill-${cls}${offPath ? " pill-off" : ""}`,
        title: `${name} : ${keyLabel(c.public_key)}, ${verdict}${offPath ? ` (${S.offPathKey})` : ""}`,
      },
      sym ? el("span", { class: "pill-sym", "aria-hidden": "true", text: sym }) : null,
      shortKey(c.public_key),
      el("span", { class: "visually-hidden", text: ` (${name}, ${verdict}${offPath ? `, ${S.offPathKey}` : ""})` }));
    };
    const items = keys.filter((k) => k.in_path).map((k) => pill(k, false));
    const status = s.chain.root_status;
    if (status && status !== "racine_chrome") {
      items.push(el("li", { class: "pill pill-unknown", title: S.rootStatus[status] || status },
        el("span", { "aria-hidden": "true", text: "?" }),
        el("span", { class: "visually-hidden", text: S.rootStatus[status] || status })));
    }
    const off = keys.filter((k) => !k.in_path && k.result === "interdite").map((k) => pill(k, true));
    return el("ol", { class: "pills", "aria-label": S.chainPillsLabel }, items, off);
  }

  function findingList(title, items, cls) {
    if (!items || !items.length) return null;
    return el("div", { class: `findings ${cls}` },
      el("h3", { text: title }),
      el("ul", {}, items.map((f) => el("li", {}, el("code", { text: f.code }), " ", f.message))));
  }

  function siteDetail(s) {
    const parts = [];
    if (s.error) {
      parts.push(el("div", { class: "findings reasons" },
        el("h3", { text: S.error }),
        el("p", {}, s.error.message, s.error.detail ? el("span", { class: "muted", text: ` (${s.error.detail})` }) : null)));
      return el("div", { class: "detail-inner" }, parts);
    }
    parts.push(findingList(S.reasons, s.reasons, "reasons"));
    parts.push(findingList(S.warnings, s.warnings, "warnings"));
    parts.push(el("p", { class: "muted" },
      `${S.connection} : ${s.remote_addr || ""} · ${s.tls_version || ""} · ${s.cipher_suite || ""}`));
    if (s.chain) {
      const results = {};
      for (const k of s.ca_keys || []) results[k.cert_index] = k.result;
      parts.push(el("h3", { text: S.chain }), el("p", { class: "hint", text: S.chainHint }));
      parts.push(el("ol", { class: "certs", start: "0" },
        s.chain.certificates.map((c) => certBlock(c, results[c.index]))));
    }
    return el("div", { class: "detail-inner" }, parts);
  }

  function certBlock(c, result) {
    const tags = [
      el("span", { class: "tag", text: S.role[c.role] || c.role }),
      el("span", { class: "tag", text: S.source[c.source] || c.source }),
      el("span", { class: `tag ${c.in_path ? "in" : "out"}`, text: c.in_path ? S.inPath : S.offPath }),
      c.chrome_root ? el("span", { class: "tag chrome", text: S.chromeRoot }) : null,
      c.constrained ? el("span", { class: "tag warn", text: S.constrained }) : null,
    ];
    let keyState, keyText;
    if (c.index === 0) {
      keyState = "leaf";
      keyText = S.leafKey;
    } else if (!c.in_path) {
      keyState = result === "interdite" ? "forbidden-off" : "off";
      keyText = `${S.keyResult[result] || result || ""} · ${S.offPathKey}`;
    } else {
      keyState = result === "interdite" ? "forbidden" : result === "inattendue" ? "unexpected" : "ok";
      keyText = S.keyResult[result] || result || "";
    }
    return el("li", { class: `cert ${c.in_path ? "" : "off-path"}` },
      el("div", { class: "cert-head" }, el("strong", { text: `#${c.index} ${c.subject_cn || c.subject}` }), " ", tags),
      el("div", { class: `key key-${keyState}` },
        el("span", { class: "key-label", text: S.publicKey }),
        el("span", { class: "key-value", text: keyLabel(c.public_key) }),
        el("span", { class: "key-result", text: keyText })),
      el("dl", { class: "cert-fields" },
        el("dt", { text: S.subject }), el("dd", { text: c.subject }),
        el("dt", { text: S.issuer }), el("dd", { text: c.issuer }),
        el("dt", { text: S.signature }), el("dd", { class: "muted" }, c.signature_algorithm, ` (${S.signatureNote})`),
        el("dt", { text: S.validity }), el("dd", { text: S.validityValue(formatDate(c.not_before), formatDate(c.not_after)) }),
        el("dt", { text: S.fingerprint }), el("dd", { class: "mono", text: c.sha256 })));
  }

  // ---- exports -----------------------------------------------------------

  async function exportAs(format) {
    if (!state.report) return;
    try {
      const resp = await fetch(`/api/export?format=${format}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(state.report),
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        showError(body.error || `HTTP ${resp.status}`);
        return;
      }
      const cd = resp.headers.get("Content-Disposition") || "";
      const name = (cd.match(/filename="([^"]+)"/) || [])[1] || `p256check.${format}`;
      const url = URL.createObjectURL(await resp.blob());
      const a = el("a", { href: url, download: name });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      showError(S.networkError);
    }
  }

  // ---- wiring ------------------------------------------------------------

  $("run").addEventListener("click", analyze);
  $("cancel").addEventListener("click", () => state.controller && state.controller.abort());
  $("targets").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && !state.running) analyze();
  });
  $("export-csv").addEventListener("click", () => exportAs("csv"));
  $("export-json").addEventListener("click", () => exportAs("json"));
})();
