// Honeypot dashboard. Captured data comes from hostile pages: everything is
// inserted with textContent (via el()), never innerHTML, and captured URLs are
// shown as text, never as clickable links.
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function api(path, opts = {}) {
  const headers = { "X-Dashboard": "1", ...(opts.body ? { "Content-Type": "application/json" } : {}) };
  const r = await fetch(path, { ...opts, headers });
  if (r.status === 204) return null;
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(data.error || r.statusText), { data, status: r.status });
  return data;
}

const fmtTime = (ts) => (ts ? new Date(ts).toLocaleString() : "");
const fmtSize = (n) => (n == null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const sev = (s) => el("span", { class: `sev ${s || "info"}` }, s || "info");
const tags = (arr) => (arr || []).map((t) => el("span", { class: "tag" }, t));
const fileUrl = (rel) => "/files/" + rel.split("/").map(encodeURIComponent).join("/");

function setStatus(msg) { $("#status").textContent = msg; }

// ------------------------------------------------------------------ tabs
const loaders = {};
let current = "overview";
function showTab(name) {
  current = name;
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab").forEach((s) => s.classList.toggle("active", s.id === `tab-${name}`));
  location.hash = name;
  loaders[name]?.();
}
$$("#tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

// ---------------------------------------------------------------- drawer
function openDrawer(title, ...content) {
  $("#drawer-title").textContent = title;
  $("#drawer-body").replaceChildren(...content);
  $("#drawer").hidden = false;
}
$("#drawer-close").addEventListener("click", () => { $("#drawer").hidden = true; });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#drawer").hidden = true; });

function kv(pairs) {
  const dl = el("dl", { class: "kv" });
  for (const [k, v] of pairs) {
    if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
    dl.append(el("dt", {}, k), el("dd", {}, v instanceof Node || Array.isArray(v) ? v : String(v)));
  }
  return dl;
}

function listBlock(title, items) {
  if (!items || !items.length) return null;
  return el("div", {}, el("h2", {}, title), el("pre", {}, items.join("\n")));
}

function showEvent(ev) {
  const parts = [kv([
    ["Time", fmtTime(ev.timestamp)], ["Type", ev.event_type], ["Severity", sev(ev.severity)],
    ["Source", ev.source], ["Persona", ev.persona_id], ["Metro", ev.metro], ["Tags", tags(ev.tags)],
  ])];
  switch (ev.event_type) {
    case "persona_session":
      parts.push(kv([["Query", ev.query], ["Engine", ev.search_engine], ["Ads seen", ev.ads_seen], ["Error", ev.error]]));
      parts.push(listBlock("Ads followed", ev.ads_followed), listBlock("Landing URLs", ev.landing_urls),
        listBlock("Blocked navigations", ev.blocked_navigations));
      break;
    case "redirect_chain":
      parts.push(kv([["Final URL", ev.final_url], ["Distinct domains", ev.distinct_domains]]));
      parts.push(listBlock("Hops", (ev.hops || []).map((h, i) => `${i + 1}. [${h.mechanism}${h.status ? " " + h.status : ""}] ${h.url}`)));
      if (ev.har_file) parts.push(el("p", {}, el("button", { onclick: () => { showTab("har"); openHar(ev.har_file); } }, "Open HAR")));
      break;
    case "suspicious_content":
      parts.push(kv([["URL", ev.url], ["Content type", ev.content_type], ["sha256", ev.sha256]]));
      parts.push(listBlock("Indicators", ev.indicators));
      if (ev.snippet) parts.push(el("h2", {}, "Snippet"), el("pre", {}, ev.snippet));
      break;
    case "lookalike_domain":
      parts.push(kv([["Domain", ev.domain], ["Impersonates", ev.impersonates], ["Technique", ev.technique], ["URL", ev.url]]));
      break;
    case "mcp_request":
      parts.push(...decoyParts(ev));
      break;
    case "email_received":
      parts.push(...emailParts(ev));
      break;
  }
  if (ev.iocs?.length) parts.push(el("h2", {}, "IOCs"), iocMiniTable(ev.iocs));
  if (ev.screenshot_files?.length) {
    parts.push(el("h2", {}, "Screenshots"));
    for (const rel of ev.screenshot_files) parts.push(el("a", { href: fileUrl(rel), target: "_blank", rel: "noopener" }, el("img", { src: fileUrl(rel), alt: rel, loading: "lazy" })));
  }
  const raw = { ...ev }; delete raw._file; delete raw.screenshot_files; delete raw.har_file; delete raw.raw_file;
  parts.push(el("details", {}, el("summary", {}, `Raw JSON (from ${ev._file || "?"})`), el("pre", {}, JSON.stringify(raw, null, 2))));
  openDrawer(ev.event_type.replace(/_/g, " "), ...parts.filter(Boolean));
}

function decoyParts(ev) {
  return [
    kv([["Method", ev.method], ["Tool", ev.tool_name], ["Source IP", ev.source_ip], ["Forwarded for", (ev.forwarded_for || []).join(", ")],
      ["Session", ev.session_id], ["Client", ev.client_info ? `${ev.client_info.name || ""} ${ev.client_info.version || ""}`.trim() : ""]]),
    listBlock("Injection indicators", ev.injection_indicators),
    listBlock("Canary tokens", ev.canary_tokens),
    ev.arguments ? el("div", {}, el("h2", {}, "Arguments"), el("pre", {}, JSON.stringify(ev.arguments, null, 2))) : null,
    ev.headers && Object.keys(ev.headers).length ? el("div", {}, el("h2", {}, "Headers"), el("pre", {}, Object.entries(ev.headers).map(([k, v]) => `${k}: ${v}`).join("\n"))) : null,
  ];
}

function emailParts(ev) {
  const att = ev.attachments || [];
  return [
    kv([["Subject", ev.subject], ["From", [ev.from_display, ev.from_address && `<${ev.from_address}>`].filter(Boolean).join(" ")],
      ["Reply-To", (ev.reply_to || []).join(", ")], ["Return-Path", ev.return_path], ["To", (ev.to || []).join(", ")],
      ["Date header", ev.date_header], ["Mailbox", `${ev.mailbox} / ${ev.folder}`], ["Message-ID", ev.message_id],
      ["Auth", Object.entries(ev.auth_results || {}).map(([k, v]) => `${k}=${v}`).join(" ")],
      ["Size", fmtSize(ev.size)], ["sha256", ev.sha256]]),
    listBlock("Indicators", ev.indicators),
    ev.snippet ? el("div", {}, el("h2", {}, "Body (plain text, first 1000 chars)"), el("pre", {}, ev.snippet)) : null,
    listBlock("Links (not clickable)", ev.urls),
    listBlock("Phone numbers", ev.phone_numbers),
    att.length ? el("div", {}, el("h2", {}, "Attachments (hashed, never opened)"), el("table", {},
      el("thead", {}, el("tr", {}, ["Name", "Type", "Size", "sha256", "Flags"].map((h) => el("th", {}, h)))),
      el("tbody", {}, att.map((a) => el("tr", {}, el("td", { class: "url" }, a.filename || ""), el("td", {}, a.content_type),
        el("td", { class: "nowrap" }, fmtSize(a.size)), el("td", { class: "url" }, a.sha256), el("td", {}, tags(a.flags))))))) : null,
    listBlock("Received from (public IPs)", ev.received_ips),
    ev.raw_file ? el("p", {}, el("a", { href: fileUrl(ev.raw_file), download: "" }, el("button", { type: "button" }, "Download raw .eml.gz")),
      el("span", { class: "muted" }, " Hostile content: open only in an isolated analysis VM.")) : null,
  ];
}

function iocMiniTable(iocs) {
  return el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Type"), el("th", {}, "Value"), el("th", {}, "Reason"), el("th", {}, "Conf."))),
    el("tbody", {}, iocs.map((i) => el("tr", {}, el("td", {}, i.type), el("td", { class: "url" }, i.value), el("td", {}, i.reason), el("td", {}, (i.confidence ?? 0).toFixed(2))))));
}

// -------------------------------------------------------------- overview
function bars(container, obj, onClick) {
  const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map((e) => e[1]));
  container.replaceChildren(...(entries.length ? entries.map(([k, v]) => {
    const fill = el("div", { class: "fill" }); fill.style.width = `${(100 * v) / max}%`;
    return el("div", { class: "bar", title: k, onclick: () => onClick?.(k) }, el("span", { class: "k" }, k), el("div", { class: "track" }, fill), el("span", { class: "v" }, v));
  }) : [el("p", { class: "muted" }, "No events yet.")]));
}

loaders.overview = async () => {
  const s = await api("/api/summary");
  const card = (n, l, tab) => el("div", { class: "card", onclick: () => showTab(tab) }, el("div", { class: "n" }, n), el("div", { class: "l" }, l));
  $("#cards").replaceChildren(
    card(s.total_events, "events", "events"), card(s.high_or_worse, "high / critical", "events"),
    card(s.decoy_hits, "decoy hits", "decoy"), card(s.emails ?? 0, "emails", "email"), card(s.ioc_count, "unique IOCs", "iocs"),
    card(s.screenshot_count, "screenshots", "screenshots"), card(s.har_count, "HAR files", "har"),
  );
  bars($("#by-type"), s.by_type, (t) => { $("#event-filters").elements.type.value = t; eventsOffset = 0; showTab("events"); });
  bars($("#by-persona"), s.by_persona, (p) => { $("#event-filters").elements.persona.value = p; eventsOffset = 0; showTab("events"); });
  $("#recent-alerts").replaceChildren(s.recent_alerts.length ? eventsTable(s.recent_alerts) : el("p", { class: "muted" }, "Nothing above info severity yet."));
  setStatus(s.latest ? `Latest event ${fmtTime(s.latest)}` : "No events captured yet");
};

// ---------------------------------------------------------------- events
function eventSummary(ev) {
  switch (ev.event_type) {
    case "persona_session": return `${ev.search_engine}: "${ev.query}" (${ev.ads_seen} ads${ev.error ? ", " + ev.error : ""})`;
    case "redirect_chain": return `${(ev.hops || []).length} hops, ${ev.distinct_domains} domains → ${ev.final_url}`;
    case "suspicious_content": return `${(ev.indicators || []).join(", ")} @ ${ev.url}`;
    case "lookalike_domain": return `${ev.domain} looks like ${ev.impersonates} (${ev.technique})`;
    case "mcp_request": return `${ev.method}${ev.tool_name ? " " + ev.tool_name : ""} from ${ev.source_ip || "?"}`;
    case "email_received": return `${ev.from_address || "?"}: ${ev.subject || "(no subject)"}`;
    default: return "";
  }
}

function eventsTable(events) {
  return el("table", {},
    el("thead", {}, el("tr", {}, ["Time", "Severity", "Type", "Persona", "Summary"].map((h) => el("th", {}, h)))),
    el("tbody", {}, events.map((ev) => el("tr", { class: "click", onclick: () => showEvent(ev) },
      el("td", { class: "nowrap" }, fmtTime(ev.timestamp)), el("td", {}, sev(ev.severity)), el("td", { class: "nowrap" }, ev.event_type),
      el("td", {}, ev.persona_id || ""), el("td", { class: "url" }, eventSummary(ev))))));
}

const PAGE = 100;
let eventsOffset = 0;
loaders.events = async () => {
  const f = $("#event-filters");
  const qs = new URLSearchParams({ limit: PAGE, offset: eventsOffset });
  for (const k of ["type", "severity", "persona", "q"]) if (f.elements[k].value) qs.set(k, f.elements[k].value);
  const r = await api(`/api/events?${qs}`);
  $("#events-table").replaceChildren(r.events.length ? eventsTable(r.events) : el("p", { class: "muted" }, "No matching events."));
  $("#events-page").textContent = r.total ? `${r.offset + 1}–${Math.min(r.offset + PAGE, r.total)} of ${r.total}` : "";
  $("#events-prev").disabled = r.offset === 0;
  $("#events-next").disabled = r.offset + PAGE >= r.total;
};
$("#event-filters").addEventListener("submit", (e) => { e.preventDefault(); eventsOffset = 0; loaders.events(); });
$("#events-prev").addEventListener("click", () => { eventsOffset = Math.max(0, eventsOffset - PAGE); loaders.events(); });
$("#events-next").addEventListener("click", () => { eventsOffset += PAGE; loaders.events(); });

// ----------------------------------------------------------------- decoy
loaders.decoy = async () => {
  const qs = new URLSearchParams({ type: "mcp_request", limit: 1000 });
  const q = $("#decoy-filters").elements.q.value; if (q) qs.set("q", q);
  const r = await api(`/api/events?${qs}`);
  $("#decoy-table").replaceChildren(r.events.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["Time", "Severity", "Method", "Tool", "Source IP", "Client", "Flags"].map((h) => el("th", {}, h)))),
    el("tbody", {}, r.events.map((ev) => el("tr", { class: "click", onclick: () => showEvent(ev) },
      el("td", { class: "nowrap" }, fmtTime(ev.timestamp)), el("td", {}, sev(ev.severity)), el("td", {}, ev.method), el("td", {}, ev.tool_name || ""),
      el("td", {}, [ev.source_ip, ...(ev.forwarded_for || [])].filter(Boolean).join(" ← ")),
      el("td", {}, ev.client_info ? `${ev.client_info.name || ""} ${ev.client_info.version || ""}` : ""),
      el("td", {}, (ev.injection_indicators || []).length ? el("span", { class: "tag" }, `${ev.injection_indicators.length} injection`) : null,
        (ev.canary_tokens || []).length ? el("span", { class: "tag" }, `${ev.canary_tokens.length} canary`) : null))))) :
    el("p", { class: "muted" }, "No MCP decoy requests yet."));
};
$("#decoy-filters").addEventListener("submit", (e) => { e.preventDefault(); loaders.decoy(); });

// ----------------------------------------------------------------- email
loaders.email = async () => {
  const f = $("#email-filters");
  const qs = new URLSearchParams({ type: "email_received", limit: 1000 });
  for (const k of ["persona", "severity", "q"]) if (f.elements[k].value) qs.set(k, f.elements[k].value);
  const r = await api(`/api/events?${qs}`);
  $("#email-table").replaceChildren(r.events.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["Time", "Severity", "Persona", "From", "Subject", "Flags"].map((h) => el("th", {}, h)))),
    el("tbody", {}, r.events.map((ev) => el("tr", { class: "click", onclick: () => showEvent(ev) },
      el("td", { class: "nowrap" }, fmtTime(ev.timestamp)), el("td", {}, sev(ev.severity)), el("td", {}, ev.persona_id || "unrouted"),
      el("td", { class: "url" }, ev.from_display ? `${ev.from_display} <${ev.from_address || "?"}>` : (ev.from_address || "")),
      el("td", { class: "url" }, ev.subject || "(no subject)"),
      el("td", {}, (ev.urls || []).length ? el("span", { class: "tag" }, `${ev.urls.length} links`) : null,
        (ev.attachments || []).length ? el("span", { class: "tag" }, `${ev.attachments.length} attach.`) : null,
        (ev.phone_numbers || []).length ? el("span", { class: "tag" }, `${ev.phone_numbers.length} phone`) : null,
        (ev.indicators || []).length ? el("span", { class: "tag" }, `${ev.indicators.length} indicators`) : null))))) :
    el("p", { class: "muted" }, "No email yet. Add MAILBOXES to .env and set each persona's lure email."));
};
$("#email-filters").addEventListener("submit", (e) => { e.preventDefault(); loaders.email(); });

// ------------------------------------------------------------------ iocs
let lastIocs = [];
loaders.iocs = async () => {
  const f = $("#ioc-filters");
  const qs = new URLSearchParams(); if (f.elements.type.value) qs.set("type", f.elements.type.value); if (f.elements.q.value) qs.set("q", f.elements.q.value);
  const r = await api(`/api/iocs?${qs}`);
  lastIocs = r.iocs;
  $("#ioc-table").replaceChildren(r.iocs.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["Type", "Value", "Seen", "Conf.", "Reasons", "Personas", "Last seen"].map((h) => el("th", {}, h)))),
    el("tbody", {}, r.iocs.map((i) => el("tr", { class: "click", onclick: () => showIoc(i) },
      el("td", {}, i.type), el("td", { class: "url" }, i.value), el("td", {}, i.count), el("td", {}, i.confidence.toFixed(2)),
      el("td", {}, tags(i.reasons)), el("td", {}, tags(i.personas)), el("td", { class: "nowrap" }, fmtTime(i.last_seen)))))) :
    el("p", { class: "muted" }, "No IOCs yet."));
};
$("#ioc-filters").addEventListener("submit", (e) => { e.preventDefault(); loaders.iocs(); });
async function showIoc(i) {
  const evs = await api(`/api/events?${new URLSearchParams({ q: i.value, limit: 200 })}`);
  openDrawer(`${i.type} IOC`, el("pre", {}, i.value),
    kv([["Times seen", i.count], ["Max confidence", i.confidence.toFixed(2)], ["First seen", fmtTime(i.first_seen)], ["Last seen", fmtTime(i.last_seen)],
      ["Reasons", tags(i.reasons)], ["Event types", tags(i.event_types)], ["Personas", tags(i.personas)]]),
    el("button", { onclick: () => navigator.clipboard?.writeText(i.value) }, "Copy value"),
    el("h2", {}, "Related events"), eventsTable(evs.events));
}
$("#ioc-export").addEventListener("click", () => {
  const cell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [["type", "value", "count", "confidence", "first_seen", "last_seen", "reasons", "personas"],
    ...lastIocs.map((i) => [i.type, i.value, i.count, i.confidence, i.first_seen, i.last_seen, i.reasons.join("; "), i.personas.join("; ")])];
  const blob = new Blob([rows.map((r) => r.map(cell).join(",")).join("\r\n")], { type: "text/csv" });
  const a = el("a", { href: URL.createObjectURL(blob), download: "honeypot-iocs.csv" }); a.click(); URL.revokeObjectURL(a.href);
});

// ------------------------------------------------------------ screenshots
loaders.screenshots = async () => {
  const f = $("#shot-filters");
  const qs = new URLSearchParams(); if (f.elements.persona.value) qs.set("persona", f.elements.persona.value); if (f.elements.kind.value) qs.set("kind", f.elements.kind.value);
  const r = await api(`/api/screenshots?${qs}`);
  $("#shots").replaceChildren(...(r.screenshots.length ? r.screenshots.map((s) => el("div", { class: "shot", onclick: () => showShot(s) },
    el("img", { src: fileUrl(s.path), alt: s.name, loading: "lazy" }),
    el("div", { class: "cap" }, el("strong", {}, s.persona), ` · ${s.kind} · ${fmtTime(s.modified)}`))) :
    [el("p", { class: "muted" }, "No screenshots yet.")]));
};
$("#shot-filters").addEventListener("submit", (e) => { e.preventDefault(); loaders.screenshots(); });
async function showShot(s) {
  const evs = await api(`/api/events?${new URLSearchParams({ type: "persona_session", q: s.name, limit: 5 })}`);
  const ev = evs.events[0];
  openDrawer(`${s.persona} · ${s.kind}`,
    el("a", { href: fileUrl(s.path), target: "_blank", rel: "noopener" }, el("img", { src: fileUrl(s.path), alt: s.name })),
    kv([["File", s.path], ["Size", fmtSize(s.size)], ["Taken", fmtTime(s.modified)]]),
    ev ? el("div", {}, el("h2", {}, "Session"), kv([["Query", ev.query], ["Engine", ev.search_engine], ["Ads seen", ev.ads_seen]]),
      listBlock("Landing URLs", ev.landing_urls), el("button", { onclick: () => showEvent(ev) }, "Open session event")) : null);
}

// ------------------------------------------------------------------- har
loaders.har = async () => {
  const f = $("#har-filters");
  const qs = new URLSearchParams(); if (f.elements.persona.value) qs.set("persona", f.elements.persona.value);
  const r = await api(`/api/har?${qs}`);
  $("#har-list").replaceChildren(...(r.files.length ? r.files.map((h) => el("div", { class: "list-item", "data-path": h.path, onclick: () => openHar(h.path) },
    el("strong", {}, h.persona), el("div", { class: "muted" }, `${fmtTime(h.modified)} · ${fmtSize(h.size)}`))) :
    [el("p", { class: "muted" }, "No HAR files yet.")]));
};
$("#har-filters").addEventListener("submit", (e) => { e.preventDefault(); loaders.har(); });
async function openHar(rel) {
  $$("#har-list .list-item").forEach((n) => n.classList.toggle("active", n.dataset.path === rel));
  const box = $("#har-detail");
  box.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  try {
    const h = await api(`/api/har/${rel.split("/").map(encodeURIComponent).join("/")}`);
    box.replaceChildren(
      el("div", { class: "toolbar" }, el("strong", {}, rel), el("span", { class: "muted" }, `${h.total_entries} requests${h.truncated ? " (first 2000 shown)" : ""}`),
        el("a", { href: fileUrl(rel), download: "" }, el("button", { type: "button" }, "Download .har"))),
      el("table", {}, el("thead", {}, el("tr", {}, ["Time", "Method", "Status", "URL", "Type", "Size"].map((x) => el("th", {}, x)))),
        el("tbody", {}, h.entries.map((e) => el("tr", {},
          el("td", { class: "nowrap" }, e.started ? new Date(e.started).toLocaleTimeString() : ""), el("td", {}, e.method), el("td", {}, e.status),
          el("td", { class: "url" }, e.url, e.redirect ? el("div", { class: "muted" }, `→ ${e.redirect}`) : null),
          el("td", {}, (e.mime || "").split(";")[0]), el("td", { class: "nowrap" }, fmtSize(e.size)))))));
  } catch (err) {
    box.replaceChildren(el("p", { class: "error" }, err.message));
  }
}

// -------------------------------------------------------------- personas
let personas = [];
let editingId = null;
loaders.personas = async () => {
  const r = await api("/api/personas");
  personas = r.personas;
  $("#personas-file").textContent = r.file;
  fillPersonaSelects();
  $("#persona-list").replaceChildren(...personas.map((p) => el("div", { class: "panel persona-card" },
    el("h3", {}, p.display_name), el("div", { class: "muted" }, p.id, p.email ? ` · ${p.email}` : ""),
    el("div", {}, tags(p.search_engines), ` · ${p.viewport.width}×${p.viewport.height} · ${p.locale} · ${p.timezone_id}`),
    el("ul", {}, p.queries.map((q) => el("li", {}, q))),
    el("div", { class: "toolbar" },
      el("button", { onclick: () => editPersona(p) }, "Edit"),
      el("button", { onclick: () => editPersona({ ...p, id: `${p.id}_copy`, display_name: `${p.display_name} (copy)`, email: null }, true) }, "Duplicate"),
      el("button", { class: "danger", onclick: () => deletePersona(p) }, "Delete")))));
};

function fillPersonaSelects() {
  for (const sel of $$(".persona-select")) {
    const keep = sel.value;
    sel.replaceChildren(el("option", { value: "" }, "All personas"), ...personas.map((p) => el("option", { value: p.id }, p.id)));
    sel.value = keep;
  }
}

const NEW_PERSONA = {
  id: "", display_name: "", locale: "en-US", timezone_id: "America/Indiana/Indianapolis", viewport: { width: 1366, height: 768 },
  user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  search_engines: ["bing", "duckduckgo"], queries: [], email: null,
};

function editPersona(p, isNew = false) {
  editingId = isNew ? null : p.id;
  const f = $("#persona-form");
  $("#persona-form-title").textContent = isNew ? "New persona" : `Edit ${p.id}`;
  f.elements.id.value = p.id; f.elements.display_name.value = p.display_name; f.elements.user_agent.value = p.user_agent;
  f.elements.width.value = p.viewport.width; f.elements.height.value = p.viewport.height; f.elements.locale.value = p.locale; f.elements.timezone_id.value = p.timezone_id;
  $$("input[name=engine]", f).forEach((c) => { c.checked = p.search_engines.includes(c.value); });
  f.elements.queries.value = p.queries.join("\n");
  f.elements.email.value = p.email || "";
  $("#persona-error").textContent = "";
  $("#persona-dialog").showModal();
}
$("#persona-new").addEventListener("click", () => editPersona(NEW_PERSONA, true));
$("#persona-cancel").addEventListener("click", () => $("#persona-dialog").close());
$("#persona-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = {
    id: f.elements.id.value.trim(), display_name: f.elements.display_name.value.trim(), user_agent: f.elements.user_agent.value.trim(),
    viewport: { width: Number(f.elements.width.value), height: Number(f.elements.height.value) }, locale: f.elements.locale.value.trim(), timezone_id: f.elements.timezone_id.value.trim(),
    search_engines: $$("input[name=engine]:checked", f).map((c) => c.value),
    queries: f.elements.queries.value.split("\n").map((q) => q.trim()).filter(Boolean),
    email: f.elements.email.value.trim() || null,
  };
  try {
    if (editingId) await api(`/api/personas/${encodeURIComponent(editingId)}`, { method: "PUT", body: JSON.stringify(body) });
    else await api("/api/personas", { method: "POST", body: JSON.stringify(body) });
    $("#persona-dialog").close();
    loaders.personas();
  } catch (err) {
    const details = Array.isArray(err.data?.details) ? err.data.details.map((d) => `${(d.loc || []).join(".")}: ${d.msg}`).join("\n") : "";
    $("#persona-error").textContent = [err.message, details].filter(Boolean).join("\n");
  }
});
async function deletePersona(p) {
  if (!confirm(`Delete persona "${p.id}"? Its past captures are kept.`)) return;
  try { await api(`/api/personas/${encodeURIComponent(p.id)}`, { method: "DELETE" }); loaders.personas(); }
  catch (err) { alert(err.message); }
}

// ------------------------------------------------------------------ boot
api("/api/personas").then((r) => { personas = r.personas; fillPersonaSelects(); }).catch(() => {});
showTab(loaders[location.hash.slice(1)] ? location.hash.slice(1) : "overview");
setInterval(() => { if (current === "overview" && $("#drawer").hidden) loaders.overview().catch(() => {}); }, 30000);
