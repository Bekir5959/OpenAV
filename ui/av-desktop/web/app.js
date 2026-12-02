// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
// The OpenAV desktop app's front end (Phase 12 WP E, D-305). It only draws view models the
// Rust side computed from the service's answers. Every node is built with createElement and
// textContent: no HTML string ever reaches the document (tested by av-desktop-model).

const tauri = window.__TAURI__;
const invoke = tauri.core.invoke;
const current = tauri.window.getCurrentWindow();
const offset = -new Date().getTimezoneOffset() * 60;
const params = new URLSearchParams(location.search);
const SVG = "http://www.w3.org/2000/svg";

let brand = { path: "", version: "" };

// ---- DOM helpers -------------------------------------------------------------------------

function el(tag, opts = {}, ...children) {
  const n = document.createElement(tag);
  if (opts.cls) n.className = opts.cls;
  if (opts.text !== undefined) n.textContent = String(opts.text);
  // CSSOM, not the style attribute: the CSP allows no inline style attributes.
  if (opts.style) n.style.cssText = opts.style;
  for (const [k, v] of Object.entries(opts.attrs || {})) n.setAttribute(k, String(v));
  if (opts.on) for (const [k, v] of Object.entries(opts.on)) n.addEventListener(k, v);
  for (const c of children) if (c) n.append(c);
  return n;
}

function svgIcon(d, size = 16, stroke = true) {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("viewBox", stroke ? "0 0 24 24" : "0 0 512 512");
  s.setAttribute("width", String(size));
  s.setAttribute("height", String(size));
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path");
  p.setAttribute("d", d);
  if (stroke) {
    s.setAttribute("fill", "none");
    s.setAttribute("stroke", "currentColor");
    s.setAttribute("stroke-width", "1.5");
    s.setAttribute("stroke-linecap", "round");
    s.setAttribute("stroke-linejoin", "round");
  } else {
    p.setAttribute("fill", "currentColor");
  }
  s.append(p);
  return s;
}

function mark(size = 16) {
  const s = svgIcon(brand.path, size, false);
  s.classList.add("mark");
  return s;
}

function word(w) {
  return el("span", { cls: `word tone-${w.tone}`, text: w.text });
}

function block(label, info, ...rows) {
  const head = el("div", { cls: "head" }, el("h2", { text: label }));
  if (info) head.append(el("span", { cls: "info", text: info }));
  return el("section", {}, head, el("div", { cls: "block" }, ...rows));
}

function smallLine(line) {
  const d = el("span", { cls: "dline", attrs: { role: "img", "aria-label": line.label } });
  d.append(el("span", { cls: "track" }));
  const fill = el("span", { cls: `fill bg-${line.tone}` });
  fill.style.width = `${(line.fill * 100).toFixed(2)}%`;
  d.append(fill);
  for (const t of line.ticks) {
    const tick = el("span", { cls: "tick" });
    tick.style.left = `${(t * 100).toFixed(2)}%`;
    d.append(tick);
  }
  return d;
}

// A button that names its pending action and shows the result for 1.5 s; errors appear as a
// short line beside it.
function actionButton(label, cls, pending, done, fail, run) {
  const err = el("span", { cls: "err" });
  const b = el("button", { cls: `btn ${cls}`, text: label, attrs: { type: "button" } });
  b.addEventListener("click", async () => {
    err.textContent = "";
    b.disabled = true;
    b.textContent = pending;
    try {
      await run();
      b.textContent = done;
      setTimeout(() => {
        b.textContent = label;
        b.disabled = false;
      }, 1500);
    } catch (e) {
      b.textContent = label;
      b.disabled = false;
      // An uninstalled copy may not elevate (D-327): say why instead of "try again".
      if (e && e.kind === "not_installed") err.textContent = "Administrator actions are available only for an installed OpenAV";
      else if (!e || e.kind !== "cancelled") err.textContent = fail;
    }
  });
  return [b, err];
}

function unreachable(retry, failure) {
  const text =
    failure && failure.kind === "untrusted"
      ? "The service could not be verified"
      : "Can't reach the service";
  return el(
    "section",
    { cls: "moment" },
    el("p", { cls: "copy", text }),
    el("div", { cls: "actions", style: "margin-top: 16px" },
      el("button", { cls: "btn", text: "Try again", attrs: { type: "button" }, on: { click: retry } })),
  );
}

// ---- Main window -------------------------------------------------------------------------

const ICONS = {
  overview: "M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z",
  scan: "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13z M15.5 15.5L20 20",
  findings: "M5 21V4 M5 4h12l-2.5 4l2.5 4H5",
  vault: "M6 11h12v9H6z M8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  log: "M8 6h12 M8 12h12 M8 18h12 M4 6h.01 M4 12h.01 M4 18h.01",
  protection: "M3 12h4l3-7l4 14l3-7h4",
  settings: "M4 7h9 M17 7h3 M4 17h3 M11 17h9 M15 5v4 M9 15v4",
  about: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M12 11v5 M12 7.5h.01",
};
const PAGES = [
  ["overview", "Overview"],
  ["scan", "Scan"],
  ["findings", "Findings"],
  ["vault", "Vault"],
  ["protection", "Protection"],
  ["log", "Event log"],
  ["settings", "Settings"],
];

let canvas;
let nav;
let scanTimer = null;

function setTitle(page) {
  const t = `${page} \\ OpenAV`;
  document.title = t;
  current.setTitle(t).catch(() => {});
}

function titlebar() {
  const bar = el("div", { cls: "titlebar" });
  bar.append(mark(16), el("span", { cls: "name", text: "OpenAV" }));
  const drag = el("div", { cls: "drag", attrs: { "data-tauri-drag-region": "" } });
  bar.append(drag);
  const btn = (label, d, run) =>
    el("button", { cls: "winbtn", attrs: { type: "button", "aria-label": label }, on: { click: run } }, svgIcon(d, 14));
  bar.append(
    btn("Minimise", "M6 12h12", () => current.minimize()),
    btn("Maximise", "M7 7h10v10H7z", () => current.toggleMaximize()),
    btn("Close", "M6 6l12 12 M18 6L6 18", () => current.close()),
  );
  return bar;
}

function sidebar(active, attention) {
  const n = el("nav", { cls: "sidebar", attrs: { "aria-label": "Main menu" } });
  for (const [id, label] of PAGES) {
    const a = el("a", { attrs: { href: `#/${id}` } }, svgIcon(ICONS[id]), el("span", { cls: "label", text: label }));
    if (id === active) a.setAttribute("aria-current", "page");
    if (id === "findings" && attention) a.append(el("span", { cls: "dot", attrs: { "aria-label": "Unreviewed findings" } }));
    n.append(a);
  }
  n.append(el("div", { cls: "grow" }));
  const about = el("a", { attrs: { href: "#/settings/about" } }, svgIcon(ICONS.about), el("span", { cls: "label", text: "About" }));
  n.append(about);
  return n;
}

function setNav(active, attention) {
  const fresh = sidebar(active, attention);
  nav.replaceWith(fresh);
  nav = fresh;
}

function show(nodes) {
  canvas.replaceChildren(...nodes.filter(Boolean));
  canvas.scrollTop = 0;
}

function go(route) {
  location.hash = `#/${route}`;
}

function findingRow(r, showState = false) {
  const name = el("button", { cls: "namelink ellipsis", text: r.name, attrs: { type: "button" }, on: { click: () => go(`finding/${r.id}`) } });
  const row = el("div", { cls: "row two" }, word(r.word), name, el("span", { cls: "mono ellipsis grow", text: r.folder }), smallLine(r.line),
    el("span", { cls: "dline-score tnum", text: r.line.score }), el("span", { cls: "meta", text: r.when }));
  if (showState && r.state) row.append(el("span", { cls: "meta", text: r.state }));
  return row;
}

async function quickScan() {
  await invoke("scan_start", { kind: "quick", path: null });
  go("scan");
}

async function chooseFolder() {
  const path = await invoke("choose_folder");
  if (!path) return;
  await invoke("scan_start", { kind: "folder", path });
  go("scan");
}

async function renderOverview() {
  setTitle("Overview");
  const v = await invoke("overview", { offset });
  setNav("overview", v.attention);
  const figs = el("div", { cls: "figures" });
  for (const f of v.figures) {
    figs.append(el("div", { cls: "figure" }, el("span", { cls: `n tone-${f.tone}`, text: f.value }), el("span", { cls: "l", text: f.label })));
  }
  const [qs, qsErr] = actionButton("Quick scan", "primary", "Starting…", "Started", "Couldn't start. Try again.", quickScan);
  const [cf, cfErr] = actionButton("Choose folder", "", "Choosing…", "Started", "Couldn't start. Try again.", chooseFolder);
  const top = el("section", {}, el("div", { cls: "head", style: "align-items: flex-end; margin: 0" }, figs, el("div", { cls: "actions" }, cfErr, qsErr, cf, qs)));
  const nodes = [top];
  const first = v.scans.length === 0 && v.review.length === 0 && v.figures[0].value === "0";
  if (first) {
    nodes.push(el("section", { cls: "moment" }, el("p", { cls: "copy", text: "OpenAV is running. A quick scan checks your Downloads, Desktop and temporary files." })));
  }
  if (v.review.length > 0) {
    nodes.push(block("To review", null, ...v.review.map((r) => findingRow(r))));
  }
  const prot = v.protection.rows.map((p) => {
    const row = el("div", { cls: "row" }, el("span", { cls: "grow", text: p.name }), el("span", { cls: `hint tone-${p.tone}`, text: p.state }));
    if (p.action) row.append(el("button", { cls: "btn ghost", text: p.action[0], attrs: { type: "button" }, on: { click: () => go(p.action[1]) } }));
    return row;
  });
  nodes.push(block("Protection", v.protection.healthy, ...prot));
  if (v.scans.length > 0) {
    nodes.push(block("Recent scans", null, ...v.scans.map((s) =>
      el("div", { cls: "row dense" }, el("span", { cls: "hint", text: s.when, style: "width: 120px" }), el("span", { cls: "grow ellipsis", text: s.scope }),
        el("span", { cls: "hint", text: s.result }), el("span", { cls: "meta", text: s.duration, style: "width: 56px; text-align: right" })))));
  }
  show(nodes);
}

async function renderFindings(before = null, rows = []) {
  setTitle("Findings");
  const v = await invoke("findings", { offset, before });
  setNav("findings", v.attention);
  const all = rows.concat(v.rows);
  if (all.length === 0) {
    show([el("p", { cls: "empty", text: "No findings" })]);
    return;
  }
  const nodes = [block("Findings", `${all.length} shown`, ...all.map((r) => findingRow(r, true)))];
  if (v.next !== null) {
    nodes.push(el("div", {}, el("button", { cls: "btn ghost", text: "Show older", attrs: { type: "button" }, on: { click: () => renderFindings(v.next, all).catch(fail(() => renderFindings())) } })));
  }
  show(nodes);
}

function largeLine(line) {
  const bar = el("div", { cls: "bar", attrs: { role: "img", "aria-label": line.label } });
  const stack = el("div", { cls: "stack" });
  for (const s of line.segments) {
    const seg = el("span", { cls: `seg step-${s.step}`, attrs: { title: `${s.source} ${s.points}` } });
    seg.style.width = `${(s.width * 100).toFixed(2)}%`;
    stack.append(seg);
  }
  bar.append(stack);
  const total = el("span", { cls: `total bg-${line.tone}` });
  total.style.left = `${(line.total_at * 100).toFixed(2)}%`;
  bar.append(total);
  for (const [at, label] of line.ticks) {
    const t = el("span", { cls: "tick" });
    t.style.left = `${(at * 100).toFixed(2)}%`;
    const l = el("span", { cls: "ticklabel", text: label });
    l.style.left = `${(at * 100).toFixed(2)}%`;
    bar.append(t, l);
  }
  return el("div", { cls: "decision" },
    el("div", { cls: "figure-key" }, el("span", { cls: "key", text: line.score }), el("span", { cls: "muted", text: "score" })), bar);
}

async function renderFinding(id) {
  const p = await invoke("finding", { id: Number(id), offset });
  setTitle(p.name);
  setNav("findings", false);
  const buttons = el("div", { cls: "actions" });
  const [sf, sfErr] = actionButton("Show in folder", "ghost", "Opening…", "Opened", "Couldn't open. Try again.", () => invoke("show_in_folder", { id: p.id }));
  buttons.append(sfErr, sf);
  if (p.can_trust) {
    const [tr, trErr] = actionButton("Trust", "", "Trusting…", "Trusted", "Couldn't trust. Try again.", async () => {
      await invoke("trust", { id: p.id });
      setTimeout(() => renderFinding(id).catch(() => {}), 1600);
    });
    buttons.append(trErr, tr);
  }
  if (p.can_vault) {
    const [mv, mvErr] = actionButton("Move to vault", "primary", "Moving…", "Moved", "Couldn't move. Try again.", async () => {
      await invoke("move_to_vault", { id: p.id });
      setTimeout(() => renderFinding(id).catch(() => {}), 1600);
    });
    buttons.append(mvErr, mv);
  }
  const header = el("section", { cls: "head", style: "align-items: flex-start; margin: 0" },
    el("div", { style: "display: flex; flex-direction: column; gap: 8px; min-width: 0" },
      word(p.word), el("h1", { cls: "record", text: p.name }), el("span", { cls: "mono", text: p.path }), el("span", { cls: "hint", text: p.meta })),
    buttons);
  const nodes = [header];
  const d = p.decision;
  if (d.line) nodes.push(el("section", { cls: "moment" }, largeLine(d.line)));
  const rows = d.reasons.map((r) => {
    if (r.kind === "cap" || r.kind === "decisive") {
      return el("div", { cls: "row dense" }, el("span", { style: "width: 64px; flex-shrink: 0" }),
        el("span", { cls: "hint grow", text: r.text }), el("span", { cls: "hint tnum", text: r.points, style: "width: 40px" }));
    }
    const sq = el("span", { cls: `square${r.step ? ` step-${r.step}` : ""}` });
    return el("div", { cls: "row two" }, sq, el("span", { cls: "hint", text: r.source, style: "width: 72px; flex-shrink: 0" }),
      el("div", { cls: "stack grow" }, el("span", { text: r.text || r.id }), el("span", { cls: "mono", text: r.id })),
      el("span", { cls: "mono", text: r.attack, style: "width: 88px" }),
      el("span", { cls: "tnum", text: r.points, style: "width: 40px" }));
  });
  rows.push(el("div", { cls: "row" }, el("span", { cls: "grow", text: "Total", style: "font-weight: 500" }),
    el("span", { cls: "hint", text: d.range }), word(d.word), el("span", { cls: "tnum", text: d.score, style: "width: 40px; font-weight: 500" })));
  const reasons = block("Reasons", "No layer decides alone", ...rows);
  const details = el("div", { cls: "details" });
  for (const x of p.details) {
    details.append(el("span", { cls: "k", text: x.label }), el("span", { cls: x.mono ? "v mono" : "v", text: x.value }));
  }
  const side = el("aside", { cls: "side" },
    el("section", {}, el("div", { cls: "head" }, el("h2", { text: "What this means" })), el("p", { cls: "copy", text: p.means })),
    el("section", {}, el("div", { cls: "head" }, el("h2", { text: "What OpenAV did" })), el("p", { cls: "copy", text: p.did })),
    el("section", {}, el("div", { cls: "head" }, el("h2", { text: "Details" })), details));
  nodes.push(el("div", { cls: "columns" }, reasons, side));
  show(nodes);
  // Remote analysis only with a recorded consent; the command line checks it again (D-322).
  invoke("remote_settings").then((r) => {
    const granted = (scope) => r.consent.some((c) => c.scope === scope && c.granted);
    const out = el("div", { cls: "stack" });
    const ask = (label, kind) => {
      const [b, err] = actionButton(label, "", "Asking…", "Done", "Couldn't ask. Try again.", async () => {
        const v = await invoke("ask_remote", { id: p.id, kind });
        out.replaceChildren(...v.lines.map((l) => el("div", { cls: "row dense" }, el("span", { cls: "mono", text: l }))));
      });
      return [err, b];
    };
    const row = el("div", { cls: "row" }, el("span", { cls: "hint grow", text: "Sent only with the consent you gave in Settings" }));
    const sandboxReady = async () => {
      // With the sandbox interface, the configured backend must pass its checks first (D-324).
      if (!r.wsb_supported) return true;
      try {
        const v = await invoke("sandbox_preflight");
        if (!v.ready) out.replaceChildren(...v.rows.filter((c) => c.word.text !== "Fine").map((c) => el("div", { cls: "row dense" }, word(c.word), el("span", { cls: "hint", text: `${c.title}: ${c.detail}` }))));
        return v.ready;
      } catch {
        return false;
      }
    };
    const sandboxConsent = granted("cape-lookup") || granted("cape-upload") || granted("local-sandbox");
    if (granted("llm")) row.append(...ask("Ask AI analyst", "analyst"));
    if (row.childNodes.length > 1 || sandboxConsent) canvas.append(block("Remote analysis", null, row, out));
    if (sandboxConsent) sandboxReady().then((ok) => { if (ok) row.append(...ask("Submit to sandbox", "sandbox")); });
  }).catch(() => {});
}

const SCOPES = {
  quick: "Your Downloads, Desktop and temporary files",
  full: "Every fixed drive",
  folder: "A folder you choose",
};

async function renderScan(choose = false) {
  setTitle("Scan");
  setNav("scan", false);
  if (scanTimer) clearTimeout(scanTimer);
  const s = await invoke("scan_status");
  const running = s && (s.phase === "counting" || s.phase === "running" || s.phase === "paused");
  let kind = s ? s.kind : "quick";
  const strip = el("div", { cls: "segments", attrs: { role: "group", "aria-label": "Scan kind" } });
  const target = el("span", { cls: "mono", text: s && running ? s.scope : SCOPES[kind] });
  for (const [k, label] of [["quick", "Quick"], ["full", "Full"], ["folder", "Folder"]]) {
    const b = el("button", { text: label, attrs: { type: "button", "aria-pressed": String(k === kind) } });
    b.disabled = Boolean(running);
    b.addEventListener("click", () => {
      kind = k;
      for (const x of strip.children) x.setAttribute("aria-pressed", String(x === b));
      target.textContent = SCOPES[k];
    });
    strip.append(b);
  }
  const nodes = [el("section", { cls: "head", style: "align-items: center; margin: 0" }, strip, target)];
  if (running || (s && s.phase !== undefined)) {
    const moment = el("section", { cls: "moment" });
    const controls = el("div", { cls: "actions" });
    if (running) {
      const pause = s.phase === "paused" ? ["Resume", "resume", "Resuming…"] : ["Pause", "pause", "Pausing…"];
      const [pb, pbErr] = actionButton(pause[0], "ghost", pause[2], pause[0], "Couldn't change it. Try again.", async () => {
        await invoke("scan_control", { action: pause[1] });
        renderScan().catch(fail(renderScan));
      });
      const [sb, sbErr] = actionButton("Stop", "ghost", "Stopping…", "Stopped", "Couldn't stop. Try again.", async () => {
        await invoke("scan_control", { action: "stop" });
        renderScan().catch(fail(renderScan));
      });
      controls.append(pbErr, sbErr, pb, sb);
    } else {
      controls.append(el("span", { cls: "hint", text: s.phase === "stopped" ? "Stopped" : s.phase === "failed" ? "Couldn't finish" : "Done" }));
    }
    moment.append(el("div", { cls: "head", style: "align-items: flex-end; margin: 0" },
      el("div", { style: "display: flex; align-items: baseline; gap: 10px" }, el("span", { cls: "key", text: s.done }), el("span", { cls: "muted", text: s.of })),
      controls));
    const prog = el("div", { cls: "progress", attrs: { role: "progressbar", "aria-label": "Scan", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(s.progress * 100)) } });
    const bar = el("div");
    bar.style.width = `${(s.progress * 100).toFixed(2)}%`;
    prog.append(bar);
    moment.append(prog, el("span", { cls: "mono", text: s.current }));
    if (s.error) moment.append(el("p", { cls: "err", text: s.error }));
    nodes.push(moment);
    const counters = el("section", { cls: "figures" });
    for (const f of s.counters) {
      counters.append(el("div", { cls: "figure" }, el("span", { cls: `n small tone-${f.tone}`, text: f.value }), el("span", { cls: "l", text: f.label })));
    }
    counters.append(el("span", { cls: "meta", text: "Files that couldn't be scanned aren't counted as clean", style: "align-self: flex-end; margin-left: auto" }));
    nodes.push(counters);
    if (s.attention.length > 0) {
      nodes.push(block("Needs attention", s.more || null, ...s.attention.map((a) => {
        const name = a.finding !== null
          ? el("button", { cls: "namelink", text: a.name, attrs: { type: "button" }, on: { click: () => go(`finding/${a.finding}`) } })
          : el("span", { text: a.name, style: "font-weight: 500" });
        return el("div", { cls: "row two" }, el("span", { style: "width: 88px; flex-shrink: 0" }, word(a.word)),
          el("div", { cls: "stack", style: "width: 280px; flex-shrink: 0" }, name, el("span", { cls: "mono ellipsis", text: a.folder })),
          el("span", { cls: "hint grow", text: a.reason }));
      })));
    }
  }
  if (!running) {
    const [start, startErr] = actionButton("Start scan", "primary", "Starting…", "Started", "Couldn't start. Try again.", async () => {
      if (kind === "folder") {
        const path = await invoke("choose_folder");
        if (!path) return;
        await invoke("scan_start", { kind, path });
      } else {
        await invoke("scan_start", { kind, path: null });
      }
      renderScan().catch(fail(renderScan));
    });
    nodes.splice(1, 0, el("div", { cls: "actions" }, start, startErr));
  } else {
    scanTimer = setTimeout(() => {
      if (location.hash.startsWith("#/scan")) renderScan().catch(fail(renderScan));
    }, 1000);
  }
  show(nodes);
  if (choose && !running) {
    kind = "folder";
    const path = await invoke("choose_folder");
    if (path) {
      await invoke("scan_start", { kind: "folder", path });
      renderScan().catch(fail(renderScan));
    }
  }
}

async function renderVault() {
  setTitle("Vault");
  setNav("vault", false);
  const v = await invoke("vault", { offset });
  const nodes = [];
  if (v.rows.length === 0) {
    nodes.push(el("section", {}, el("div", { cls: "head" }, el("h2", { text: "Files in the vault" })), el("p", { cls: "empty", text: "The vault is empty" })));
  } else {
    const rows = v.rows.map((r) => {
      const [rs, rsErr] = actionButton("Restore", "ghost", "Restoring…", "Restored", "Couldn't restore. Try again.", async () => {
        await invoke("vault_restore", { id: r.id });
        setTimeout(() => renderVault().catch(fail(renderVault)), 1600);
      });
      const [dl, dlErr] = actionButton("Delete", "danger", "Deleting…", "Deleted", "Couldn't delete. Try again.", async () => {
        await invoke("vault_delete", { id: r.id });
        setTimeout(() => renderVault().catch(fail(renderVault)), 1600);
      });
      return el("div", { cls: "row two" }, el("span", { style: "width: 80px; flex-shrink: 0" }, r.word ? word(r.word) : null),
        el("div", { cls: "stack grow" }, el("span", { text: r.name, style: "font-weight: 500" }), el("span", { cls: "mono ellipsis", text: r.folder })),
        el("span", { cls: "hint", text: r.when, style: "width: 120px" }), el("span", { cls: "meta", text: r.by, style: "width: 120px" }),
        el("div", { cls: "actions" }, rsErr, dlErr, rs, dl));
    });
    const sec = block("Files in the vault", v.count, ...rows);
    sec.append(el("p", { cls: "hint", text: "Files in the vault are encrypted; they can't be opened or run. A restored file returns to its old place unchanged.", style: "margin: 12px 0 0" }));
    nodes.push(sec);
  }
  nodes.push(el("section", {}, el("div", { cls: "head" }, el("h2", { text: "Never touched" })),
    el("p", { cls: "copy", text: "Windows components and Microsoft-signed system files are never moved to the vault. A false alarm can't break Windows." })));
  show(nodes);
}

// A record as a title and its sentence; the technical fields behind "Details".
function logBody(r) {
  const body = el("div", { cls: "stack grow" }, el("span", { text: r.title, style: "font-weight: 500" }), el("span", { cls: "hint", text: r.detail }));
  if (r.fields.length > 0) {
    const d = el("details", { cls: "fields" }, el("summary", { cls: "meta", text: `Details · ${r.kind}` }));
    for (const f of r.fields) d.append(el("div", { cls: "mono faint", text: `${f.key}: ${f.value}` }));
    body.append(d);
  } else {
    body.append(el("span", { cls: "meta", text: r.kind }));
  }
  return body;
}

// "Verify log": the service checks its tamper-evident log now (D-314).
function verifyLogRow() {
  const result = el("span", { cls: "hint grow", text: "Checks that no record was changed, removed or added behind OpenAV's back" });
  const [b, err] = actionButton("Verify log", "", "Verifying…", "Verified", "Couldn't verify. Try again.", async () => {
    const v = await invoke("verify_log");
    result.textContent = v.text;
    result.className = `grow tone-${v.tone}`;
  });
  return el("div", { cls: "row" }, result, err, b);
}

async function renderLog() {
  setTitle("Event log");
  setNav("log", false);
  const v = await invoke("event_log", { offset });
  const integrity = block("Integrity", null, verifyLogRow());
  if (v.rows.length === 0) {
    show([integrity, el("p", { cls: "empty", text: "No warnings or alarms" })]);
    return;
  }
  show([integrity, block("Warnings and alarms", `${v.rows.length} shown`, ...v.rows.map((r) =>
    el("div", { cls: "row two" }, el("span", { cls: "hint", text: r.when, style: "width: 120px; flex-shrink: 0" }),
      el("span", { style: "width: 72px; flex-shrink: 0" }, word(r.word)),
      logBody(r))))]);
}

// ---- Protection (Phase 12 WP F, D-313..D-317) ----------------------------------------------

function checkRow(r) {
  return el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(r.word)),
    el("div", { cls: "stack grow" }, el("span", { text: r.title }), el("span", { cls: "hint", text: r.detail })));
}

function bootBlock(v) {
  const head = el("div", { cls: "row" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(v.word)), el("span", { cls: "grow", text: v.line }));
  const [take, takeErr] = actionButton(v.baseline_label, "", "Taking…", "Taken", "Couldn't take it. Try again.", async () => {
    const fresh = await invoke("take_baseline", { offset });
    sec.replaceWith(bootBlock(fresh));
  });
  head.append(takeErr, take);
  const rows = [head];
  if (v.detail) rows.push(el("div", { cls: "row" }, el("span", { cls: "hint", text: v.detail })));
  for (const f of v.rows) {
    rows.push(el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(f.word)),
      el("div", { cls: "stack grow" }, el("span", { text: f.message }), el("span", { cls: "mono", text: f.code }))));
  }
  const sec = block("Boot records", "Compared with a baseline taken while the computer was clean", ...rows);
  sec.append(el("p", { cls: "hint", text: "Take a baseline only when you know the computer is clean. Taking one needs an administrator.", style: "margin: 12px 0 0" }));
  return sec;
}

function recoveryBlock(v) {
  const rows = [];
  if (v.problem) {
    rows.push(el("div", { cls: "row" }, el("span", { cls: "hint tone-warn", text: v.problem })));
  } else if (v.rows.length === 0) {
    rows.push(el("div", { cls: "row" }, el("span", { cls: "hint", text: "No shadow copies on this computer. Without one, Windows can't bring back an earlier version of a file." })));
  } else {
    for (const r of v.rows) {
      const row = el("div", { cls: "row dense" }, el("span", { cls: "hint", text: r.when, style: "width: 140px" }),
        el("span", { cls: "mono ellipsis grow", text: r.volume }), el("span", { cls: "meta", text: r.kind }));
      if (r.device) row.append(el("button", { cls: "btn ghost", text: "Restore a file", attrs: { type: "button" }, on: { click: () => row.after(restoreForm(r)) } }));
      rows.push(row);
    }
  }
  const sec = block("Recovery", v.rows.length > 0 ? `${v.rows.length} shadow copies` : null, ...rows);
  sec.append(el("p", { cls: "hint", text: "To get a file back from a shadow copy, right-click it in File Explorer and choose Properties, then Previous Versions.", style: "margin: 12px 0 0" }));
  return sec;
}

// Copies one file out of a shadow copy into a new file you choose (UAC; D-320).
function restoreForm(shadow) {
  const path = el("input", { cls: "field grow", attrs: { type: "text", placeholder: "C:\\Users\\you\\Documents\\report.docx", "aria-label": "File to restore", spellcheck: "false" } });
  const [b, err] = actionButton("Restore", "", "Restoring…", "Restored", "Couldn't restore it. Check the path and try again.", async () => {
    const p = path.value.trim();
    if (!p) return;
    const to = await invoke("choose_save", { name: p.split("\\").pop() });
    if (!to) return;
    await invoke("restore_from_shadow", { device: shadow.device, path: p, to });
  });
  return el("div", { cls: "row" }, el("span", { cls: "hint", text: `From ${shadow.when}`, style: "width: 140px" }), path, err, b);
}

// Deleted files of a drive, read raw by the elevated command line (UAC; D-320).
function undeleteBlock() {
  const drive = el("select", { cls: "field", attrs: { "aria-label": "Drive" } });
  for (const d of "CDEFGHIJ") drive.append(el("option", { text: `${d}:`, attrs: { value: `${d}:` } }));
  const name = el("input", { cls: "field grow", attrs: { type: "text", placeholder: "Part of the name (optional)", "aria-label": "Name filter", spellcheck: "false" } });
  const out = el("div", { cls: "stack" });
  const [b, err] = actionButton("Find deleted files", "", "Reading the drive…", "Done", "Couldn't read the drive. Try again.", async () => {
    const d = drive.value;
    const v = await invoke("undelete_list", { drive: d, name: name.value.trim() || null });
    const rows = [el("div", { cls: "row" }, el("span", { cls: "hint", text: v.summary }))];
    for (const r of v.rows) {
      const row = el("div", { cls: "row two" }, el("span", { style: "width: 152px; flex-shrink: 0" }, word(r.word)),
        el("div", { cls: "stack grow" }, el("span", { text: r.name, style: "font-weight: 500" }), el("span", { cls: "mono ellipsis", text: r.path }), el("span", { cls: "hint", text: r.detail })),
        el("span", { cls: "meta", text: r.size }));
      if (r.recoverable) {
        const [rb, rerr] = actionButton("Recover", "ghost", "Recovering…", "Recovered", "Couldn't recover it.", async () => {
          const to = await invoke("choose_save", { name: r.name });
          if (!to) return;
          await invoke("undelete_extract", { drive: d, record: r.record, sequence: r.sequence, to });
        });
        row.append(rerr, rb);
      }
      rows.push(row);
    }
    rows.push(el("div", { cls: "row" }, el("span", { cls: "hint", text: v.limits })));
    out.replaceChildren(...rows);
  });
  return block("Deleted files", "Save recovered files on another drive",
    el("div", { cls: "row" }, drive, name, err, b), out);
}

// Which ransomware encrypted these files: offline, from names and markers (D-318).
function identifyBlock() {
  const out = el("div", { cls: "stack" });
  const [b, err] = actionButton("Choose folder", "", "Examining…", "Done", "Couldn't examine it. Try again.", async () => {
    const path = await invoke("choose_folder");
    if (!path) return;
    const v = await invoke("identify_ransomware", { path });
    const rows = [el("div", { cls: "row" }, el("span", { cls: "hint", text: v.summary }))];
    if (v.families.length === 0) rows.push(el("div", { cls: "row" }, el("span", { text: "No known ransomware family matched these files." })));
    for (const f of v.families) {
      const info = el("div", { cls: "stack grow" }, el("span", { text: f.name, style: "font-weight: 500" }));
      for (const e of f.evidence) info.append(el("span", { cls: "hint", text: e }));
      if (f.decryptors.length === 0) info.append(el("span", { cls: "hint", text: "No public decryptor is known for it." }));
      for (const d of f.decryptors) info.append(el("span", { cls: "mono", text: `${d.title}: ${d.url} (${d.note})` }));
      rows.push(el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(f.word)), info));
    }
    for (const n of v.notes) rows.push(el("div", { cls: "row dense" }, el("span", { cls: "hint", text: "Ransom note", style: "width: 128px" }), el("span", { cls: "mono ellipsis grow", text: n })));
    rows.push(el("div", { cls: "row" }, el("span", { cls: "hint", text: v.disclaimer })));
    out.replaceChildren(...rows);
  });
  return block("Identify ransomware", "Offline: file names, note names and markers",
    el("div", { cls: "row" }, el("span", { cls: "grow", text: "Choose a folder with encrypted files and the ransom note" }), err, b), out);
}

// One process's memory scanned by the service's memory scanner (D-319).
function memoryBlock() {
  const pick = el("select", { cls: "field grow", attrs: { "aria-label": "Process" } });
  const note = el("span", { cls: "hint grow", text: "The result appears in the Event log" });
  const [b, err] = actionButton("Scan memory", "", "Asking…", "Queued", "Couldn't ask for it. Try again.", async () => {
    if (!pick.value) return;
    note.textContent = await invoke("scan_memory", { pid: Number(pick.value) });
  });
  invoke("processes").then((list) => {
    for (const p of list) pick.append(el("option", { text: `${p.name} (${p.pid})`, attrs: { value: String(p.pid) } }));
  }).catch(() => { note.textContent = "Couldn't list the processes"; });
  return block("Scan a process's memory", "Finds code that only exists in memory, such as a decrypted payload",
    el("div", { cls: "row" }, pick, err, b), el("div", { cls: "row" }, note, el("button", { cls: "btn ghost", text: "Event log", attrs: { type: "button" }, on: { click: () => go("log") } })));
}

// A capture file analysed by the command-line tool as you (D-318).
function captureBlock() {
  const out = el("div", { cls: "stack" });
  const [b, err] = actionButton("Choose file", "", "Analysing…", "Done", "Couldn't analyse it. Try again.", async () => {
    const path = await invoke("choose_file");
    if (!path) return;
    const v = await invoke("analyze_capture", { path });
    const rows = [el("div", { cls: "row" }, word(v.word), el("span", { cls: "hint grow", text: v.more > 0 ? `The first ${v.more} lines are not shown` : "" }))];
    for (const l of v.lines) rows.push(el("div", { cls: "row dense" }, el("span", { cls: "mono", text: l })));
    out.replaceChildren(...rows);
  });
  return block("Analyse a capture", "pcap or pcapng: TLS fingerprints, DNS and findings",
    el("div", { cls: "row" }, el("span", { cls: "grow", text: "Choose a capture file (for example from Wireshark)" }), err, b), out);
}

async function renderProtection() {
  setTitle("Protection");
  setNav("protection", false);
  const v = await invoke("protection");
  const pending = (label) => block(label, null, el("div", { cls: "row" }, el("span", { cls: "hint", text: "Checking…" })));
  const boot = pending("Boot records");
  const recovery = pending("Recovery");
  show([...v.sections.map((s) => block(s.title, s.info || null, ...s.rows.map(checkRow))), boot, recovery, undeleteBlock(), identifyBlock(), memoryBlock(), captureBlock()]);
  // The disk and WMI reads take a moment: each block fills in when its answer arrives.
  invoke("boot_records", { offset }).then((b) => boot.replaceWith(bootBlock(b)))
    .catch(() => boot.replaceWith(block("Boot records", null, el("div", { cls: "row" }, el("span", { cls: "hint tone-warn", text: "Couldn't check the boot records" })))));
  invoke("shadow_copies", { offset }).then((r) => recovery.replaceWith(recoveryBlock(r)))
    .catch(() => recovery.replaceWith(block("Recovery", null, el("div", { cls: "row" }, el("span", { cls: "hint tone-warn", text: "Couldn't list the shadow copies" })))));
}

async function renderSettings(anchor) {
  setTitle("Settings");
  setNav("settings", false);
  const v = await invoke("settings");
  const switches = v.switches.map((s) => {
    const sw = el("button", { cls: "switch", attrs: { type: "button", role: "switch", "aria-checked": String(s.on), "aria-label": s.title } });
    const err = el("span", { cls: "err" });
    sw.addEventListener("click", async () => {
      err.textContent = "";
      sw.disabled = true;
      try {
        await invoke("set_switch", { key: s.key, on: !s.on });
        renderSettings().catch(fail(renderSettings));
      } catch (e) {
        sw.disabled = false;
        if (e && e.kind === "not_installed") err.textContent = "Administrator actions are available only for an installed OpenAV";
        else if (!e || e.kind !== "cancelled") err.textContent = "Couldn't change it. Try again.";
      }
    });
    return el("div", { cls: "row setting" }, el("div", { cls: "stack grow" }, el("span", { text: s.title }), el("span", { cls: "hint", text: s.hint })), err, sw);
  });
  const remote = await remoteRows();
  const about = v.about.map((d) => {
    const value = d.label === "Source code"
      ? el("button", { cls: "link", text: d.value, attrs: { type: "button" }, on: { click: () => invoke("open_source") } })
      : el("span", { text: d.value });
    return el("div", { cls: "row dense" }, el("span", { cls: "hint", text: d.label, style: "width: 120px" }), value);
  });
  const aboutBlock = block("About", null, ...about);
  aboutBlock.id = "about";
  const capeVm = await capeVmBlock();
  show([
    block("Response", "While off, OpenAV only reports", ...switches),
    block("Remote analysis", "Nothing leaves this computer without your consent", ...remote),
    capeVm,
    aboutBlock,
  ]);
  if (anchor === "about") aboutBlock.scrollIntoView();
}

// Remote analysis set-up (D-322): your own endpoints and keys, then a consent per scope after
// its notice. Keys are written to files in your own profile and never shown again.
async function remoteRows() {
  let r;
  try {
    r = await invoke("remote_settings");
  } catch {
    return [el("div", { cls: "row" }, el("span", { cls: "hint tone-warn", text: "Couldn't read the remote analysis set-up" }))];
  }
  const input = (value, placeholder, label, secret) => el("input", { cls: "field grow", attrs: { type: secret ? "password" : "text", value, placeholder, "aria-label": label, spellcheck: "false", autocomplete: "off" } });
  const sandbox = el("select", { cls: "field", attrs: { "aria-label": "Sandbox" } });
  const backends = [["", "No sandbox"], ["cape", "CAPE (your server)"]];
  if (r.wsb_supported) backends.push(["windows-sandbox", "Windows Sandbox (on this PC)"]);
  for (const [v, t] of backends) {
    const o = el("option", { text: t, attrs: { value: v } });
    if (v === r.form.sandbox) o.setAttribute("selected", "");
    sandbox.append(o);
  }
  const cape = input(r.form.cape_endpoint, "Your CAPE server's apiv2 address", "Sandbox address", false);
  const token = input("", r.has_cape_token ? "Token saved (leave empty to keep it)" : "API token", "Sandbox token", true);
  const http = el("input", { attrs: { type: "checkbox", "aria-label": "Allow unencrypted HTTP on my local network" } });
  http.checked = !!r.form.cape_allow_http;
  const runSecs = el("input", { cls: "field", attrs: { type: "number", min: "10", max: "600", value: String(r.form.wsb_run_secs || 60), "aria-label": "Recording time in seconds" }, style: "width: 96px" });
  const wsbNet = el("input", { attrs: { type: "checkbox", "aria-label": "Give the sandbox network access" } });
  wsbNet.checked = !!r.form.wsb_networking;
  const testOut = el("div", { cls: "stack" });
  let useLocalToken = false;
  const useLocal = r.local_cape ? el("button", { cls: "btn ghost", text: "Use the local CAPE VM", attrs: { type: "button" }, on: { click: () => {
    sandbox.value = "cape";
    cape.value = r.local_cape.endpoint;
    http.checked = true;
    useLocalToken = true;
    token.value = "";
    token.setAttribute("placeholder", "The local CAPE VM's token is used");
  } } }) : null;
  const [check, checkErr] = actionButton("Check sandbox", "ghost", "Checking…", "Checked", "Couldn't check it. Save first.", async () => {
    const v = await invoke("sandbox_preflight");
    testOut.replaceChildren(el("div", { cls: "row" }, el("span", { cls: v.ready ? "hint" : "hint tone-warn", text: `${v.backend}: ${v.ready ? "ready" : "not ready"}` })),
      ...v.rows.map((c) => el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(c.word)),
        el("div", { cls: "stack grow" }, el("span", { text: c.title }), el("span", { cls: "hint", text: c.detail })))));
  });
  const [test, testErr] = actionButton("Test connection", "ghost", "Testing…", "Done", "Couldn't test it. Save first.", async () => {
    const v = await invoke("test_sandbox");
    testOut.replaceChildren(...v.lines.map((l) => el("div", { cls: "row dense" }, el("span", { cls: v.ok ? "mono" : "mono tone-warn", text: l }))));
  });
  const provider = el("select", { cls: "field", attrs: { "aria-label": "Analyst provider" } });
  for (const [v, t] of [["", "No AI analyst"], ["anthropic", "Anthropic (Claude)"], ["openai-compatible", "OpenAI-compatible server"]]) {
    const o = el("option", { text: t, attrs: { value: v } });
    if (v === r.form.llm_provider) o.setAttribute("selected", "");
    provider.append(o);
  }
  const llm = input(r.form.llm_endpoint, "The API address", "Analyst address", false);
  const model = input(r.form.llm_model, "Model (optional for Anthropic)", "Model", false);
  const key = input("", r.has_llm_key ? "Key saved (leave empty to keep it)" : "API key", "Analyst key", true);
  const note = el("span", { cls: "err" });
  const [save, saveErr] = actionButton("Save", "", "Saving…", "Saved", "Couldn't save it.", async () => {
    note.textContent = "";
    try {
      await invoke("save_remote", {
        form: { sandbox: sandbox.value, cape_endpoint: cape.value.trim(), cape_allow_http: http.checked, wsb_run_secs: Number(runSecs.value) || 0, wsb_networking: wsbNet.checked, llm_provider: provider.value, llm_endpoint: llm.value.trim(), llm_model: model.value.trim() },
        capeToken: token.value || null,
        llmKey: key.value || null,
        useLocalToken: useLocalToken && !token.value,
      });
      setTimeout(() => renderSettings().catch(fail(renderSettings)), 1600);
    } catch (e) {
      if (e && e.message) note.textContent = e.message;
      throw e;
    }
  });
  const rows = [
    el("div", { cls: "row setting" }, el("span", { text: "Sandbox", style: "width: 160px" }), sandbox, cape, token, useLocal),
    el("div", { cls: "row setting" }, el("span", { style: "width: 160px" }), el("label", { cls: "hint grow" }, http, el("span", { text: " Allow unencrypted HTTP to a CAPE server on my local or internal network (private addresses only)" })), testErr, test),
    r.wsb_supported ? el("div", { cls: "row setting" }, el("span", { text: "Windows Sandbox", style: "width: 160px" }), runSecs, el("span", { cls: "hint", text: "seconds recorded" }),
      el("label", { cls: "hint grow" }, wsbNet, el("span", { text: " Give the sandbox network access (its own consent)" })), checkErr, check) : null,
    testOut,
    el("div", { cls: "row setting" }, el("span", { text: "AI analyst", style: "width: 160px" }), provider, llm, model, key),
    el("div", { cls: "row" }, el("span", { cls: "hint grow", text: "Your own servers. Nothing is sent until you grant a consent below" }), note, saveErr, save),
  ];
  if (r.problem) rows.push(el("div", { cls: "row" }, el("span", { cls: "hint tone-warn", text: r.problem })));
  for (const c of r.consent) {
    const row = el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(c.word)),
      el("div", { cls: "stack grow" }, el("span", { text: c.title }), el("span", { cls: "mono ellipsis", text: c.endpoint })));
    if (c.configured && c.granted) {
      const [rv, rvErr] = actionButton("Revoke", "ghost", "Revoking…", "Revoked", "Couldn't revoke it.", async () => {
        await invoke("consent_set", { scope: c.scope, grant: false, networking: c.endpoint.endsWith(":networked") });
        setTimeout(() => renderSettings().catch(fail(renderSettings)), 1600);
      });
      row.append(rvErr, rv);
    } else if (c.configured) {
      const grant = el("button", { cls: "btn", text: "Grant…", attrs: { type: "button" } });
      grant.addEventListener("click", async () => {
        grant.disabled = true;
        try {
          const networking = c.endpoint.endsWith(":networked");
          const notice = await invoke("consent_notice", { scope: c.scope, networking });
          const [ok, okErr] = actionButton("I agree", "primary", "Recording…", "Granted", "Couldn't record it.", async () => {
            await invoke("consent_set", { scope: c.scope, grant: true, networking });
            setTimeout(() => renderSettings().catch(fail(renderSettings)), 1600);
          });
          const cancel = el("button", { cls: "btn ghost", text: "Cancel", attrs: { type: "button" } });
          const panel = el("div", { cls: "stack" }, ...notice.split("\n").map((l) => el("span", { cls: "hint", text: l })),
            el("div", { cls: "actions" }, okErr, cancel, ok));
          cancel.addEventListener("click", () => { panel.remove(); grant.disabled = false; });
          row.after(el("div", { cls: "row" }, panel));
        } catch {
          grant.disabled = false;
        }
      });
      row.append(grant);
    }
    rows.push(row);
  }
  return rows;
}

// The local CAPE VM (D-326): the set-up scripts installed with OpenAV, each run on request
// (elevated through UAC unless read-only), with its result and live progress.
async function capeVmBlock() {
  let v;
  try {
    v = await invoke("cape_vm");
  } catch {
    return null;
  }
  if (!v.available) return null;
  const profile = el("select", { cls: "field", attrs: { "aria-label": "VM size" } });
  for (const [val, t] of [["Balanced", "Balanced (about a third of this PC)"], ["Max", "Max (about half of this PC)"]]) profile.append(el("option", { text: t, attrs: { value: val } }));
  const progress = el("div", { cls: "stack" });
  const out = el("div", { cls: "stack" });
  const showResult = (r) => {
    const rows = [el("div", { cls: "row" }, word(r.word), el("span", { cls: "grow", text: r.message }))];
    for (const l of r.sizing) rows.push(el("div", { cls: "row dense" }, el("span", { cls: "mono", text: l })));
    if (r.sizing_problem) rows.push(el("div", { cls: "row dense" }, el("span", { cls: "hint tone-warn", text: r.sizing_problem })));
    for (const w of r.warnings) rows.push(el("div", { cls: "row dense" }, el("span", { cls: "hint tone-warn", text: w })));
    for (const c of r.checks.concat(r.steps)) {
      rows.push(el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, word(c.word)),
        el("div", { cls: "stack grow" }, el("span", { text: c.title }), c.detail ? el("span", { cls: "hint", text: c.detail }) : null)));
    }
    out.replaceChildren(...rows);
  };
  const run = async (script, dryRun, finalCheck, needs) => {
    const files = [];
    for (let i = 0; i < needs; i++) {
      const f = await invoke("choose_file");
      if (!f) return null;
      files.push(f);
    }
    const timer = setInterval(() => invoke("cape_vm_progress").then((lines) =>
      progress.replaceChildren(...lines.map((l) => el("div", { cls: "mono faint", text: l })))).catch(() => {}), 2000);
    try {
      const r = await invoke("cape_vm_run", { script, profile: profile.value, dryRun, finalCheck, files });
      showResult(r);
      return r;
    } finally {
      clearInterval(timer);
    }
  };
  const rows = [el("div", { cls: "row setting" }, el("span", { text: "VM size", style: "width: 160px" }), profile, el("span", { cls: "hint grow", text: "The numbers come from the check; nothing is changed by it" }))];
  v.scripts.forEach((sc, i) => {
    if (!sc.setup) return;
    const last = v.last[i];
    const buttons = [];
    if (sc.dry_run) {
      const [d, dErr] = actionButton("Dry run", "ghost", "Running…", "Done", "Couldn't run it.", () => run(sc.id, true, false, sc.files));
      buttons.push(dErr, d);
    }
    const [r, rErr] = actionButton(sc.files > 0 ? "Choose files and run" : "Run", "", "Running…", "Done", "Couldn't run it.", () => run(sc.id, false, false, sc.files));
    buttons.push(rErr, r);
    rows.push(el("div", { cls: "row two" }, el("span", { style: "width: 128px; flex-shrink: 0" }, last ? word(last.word) : el("span", { cls: "meta", text: "Not run" })),
      el("div", { cls: "stack grow" }, el("span", { text: sc.title }), last ? el("span", { cls: "hint", text: last.message }) : null), ...buttons));
  });
  const [rd, rdErr] = actionButton("Resize: dry run", "ghost", "Running…", "Done", "Couldn't run it.", () => run("08-resize", true, false, 0));
  const [rs, rsErr] = actionButton("Resize", "", "Resizing…", "Done", "Couldn't resize it.", () => run("08-resize", false, false, 0));
  const [st, stErr] = actionButton("Status", "", "Checking…", "Checked", "Couldn't check it.", async () => {
    await run("00-preflight", false, true, 0);
    const g = await run("07-guest-check", false, false, 0);
    if (g) showResult(g);
  });
  rows.push(el("div", { cls: "row" }, el("span", { cls: "hint grow", text: "Each step asks for an administrator; steps can be run again and continue where they stopped" }), rdErr, stErr, rsErr, rd, rs, st));
  return block("Local CAPE VM", "CAPE in a Hyper-V VM on this PC, isolated on an internal network", ...rows, progress, out);
}

function fail(retry) {
  return (e) => {
    setNav("", false);
    show([unreachable(() => route(), e)]);
    void retry;
  };
}

async function route() {
  const parts = location.hash.replace(/^#\//, "").split("/");
  const page = parts[0] || "overview";
  if (scanTimer && page !== "scan") {
    clearTimeout(scanTimer);
    scanTimer = null;
  }
  const r = {
    overview: () => renderOverview(),
    findings: () => renderFindings(),
    finding: () => renderFinding(parts[1]),
    scan: () => renderScan(parts[1] === "choose"),
    vault: () => renderVault(),
    log: () => renderLog(),
    protection: () => renderProtection(),
    settings: () => renderSettings(parts[1]),
  }[page] || (() => renderOverview());
  try {
    await r();
  } catch (e) {
    fail(route)(e);
  }
}

function mainWindow() {
  canvas = el("main", { cls: "canvas" });
  nav = sidebar("overview", false);
  const app = el("div", { cls: "app" }, titlebar(), el("div", { cls: "body" }, nav, canvas));
  document.getElementById("root").replaceChildren(app);
  window.addEventListener("hashchange", route);
  tauri.event.listen("navigate", (e) => go(String(e.payload)));
  // A start page (`--route`, checked against a closed list by the Rust side).
  const start = params.get("route");
  if (start && !location.hash) go(start);
  else route();
}

// ---- Tray popup --------------------------------------------------------------------------

async function trayPopup() {
  document.body.classList.add("popup");
  const root = document.getElementById("root");
  const open = (r) => invoke("open_main", { route: r }).then(() => current.close());
  // A click on the icon while the popup is open asks it to show fresh data.
  tauri.event.listen("refresh", () => location.reload());
  let v;
  try {
    v = await invoke("tray_view", { offset });
  } catch (e) {
    root.replaceChildren(el("div", { cls: "tray" },
      el("div", { cls: "top" }, mark(16), el("span", { cls: "brand", text: "OpenAV" })),
      el("div", { cls: "problem" }, el("span", { cls: "meta tone-warn", text: e && e.kind === "untrusted" ? "The service could not be verified" : "Can't reach the service" }),
        el("button", { cls: "btn ghost", text: "Open", attrs: { type: "button" }, on: { click: () => open("overview") } }))));
    await invoke("tray_ready", { height: root.scrollHeight });
    return;
  }
  const t = el("div", { cls: "tray" }, el("div", { cls: "top" }, mark(16), el("span", { cls: "brand", text: "OpenAV" }), el("span", { cls: "meta when", text: v.last_scan })));
  if (v.finding) {
    t.append(el("button", { cls: "finding", attrs: { type: "button" }, on: { click: () => open(`finding/${v.finding.id}`) } },
      word(v.finding.word), el("span", { text: v.finding.name, style: "font-weight: 500" }),
      el("span", { cls: "meta", text: `${v.finding.folder} · ${v.finding.when}` })));
  }
  const ghost = (label, run) => el("button", { cls: "btn ghost", text: label, attrs: { type: "button" }, on: { click: run } });
  t.append(el("div", { cls: "buttons" },
    ghost("Quick scan", () => invoke("scan_start", { kind: "quick", path: null }).finally(() => open("scan"))),
    ghost("Choose folder", () => open("scan/choose")),
    ghost("Vault", () => open("vault"))));
  if (v.problem) {
    t.append(el("div", { cls: "problem" }, el("span", { cls: "meta tone-warn", text: `${v.problem.name}: ${v.problem.state}` }), ghost("Open", () => open("overview"))));
  }
  root.replaceChildren(t);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") current.close(); });
  await invoke("tray_ready", { height: root.scrollHeight });
}

// ---- Alert -------------------------------------------------------------------------------

async function alertWindow() {
  document.body.classList.add("popup");
  const id = Number(params.get("id"));
  const root = document.getElementById("root");
  const a = await invoke("alert_view", { id });
  const buttons = el("div", { cls: "actions", style: "justify-content: flex-end" });
  buttons.append(el("button", { cls: "btn ghost", text: "Details", attrs: { type: "button" }, on: { click: () => invoke("open_main", { route: `finding/${a.id}` }).then(() => current.close()) } }));
  if (a.can_vault) {
    const [mv, mvErr] = actionButton("Move to vault", "", "Moving…", "Moved", "Couldn't move. Try again.", () => invoke("move_to_vault", { id: a.id }));
    buttons.append(mvErr, mv);
  }
  buttons.append(el("button", { cls: "btn primary", text: "Got it", attrs: { type: "button" }, on: { click: () => current.close() } }));
  const dialog = el("div", { cls: "alert", attrs: { role: "alertdialog", "aria-modal": "true", "aria-labelledby": "t" } },
    el("div", { cls: "who" }, mark(16), el("span", { text: "OpenAV" })),
    el("div", { style: "display: flex; flex-direction: column; gap: 8px" }, word(a.word), el("h1", { text: a.name, attrs: { id: "t" } }), el("span", { cls: "mono", text: a.path })),
    el("p", { cls: "copy", text: a.text }),
    buttons,
    el("p", { cls: "trust", text: a.trust }));
  root.replaceChildren(dialog);
  setTitle(a.name);
  await invoke("alert_ready", { height: root.scrollHeight });
}

// ---- Start -------------------------------------------------------------------------------

(async () => {
  brand = await invoke("brand");
  const view = params.get("view");
  if (view === "tray") await trayPopup();
  else if (view === "alert") await alertWindow();
  else mainWindow();
})();
