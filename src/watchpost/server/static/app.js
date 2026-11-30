(() => {
  "use strict";
  const app = document.getElementById("app");
  const filters = { status: "open", severity: "", q: "" };
  let current = { view: "servers", refresh: null };
  let timer = null, drawerId = null, drawerTimer = null, meta = {};

  // ---------------------------------------------------------------- helpers
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v !== false && v != null) n.setAttribute(k, v === true ? "" : v);
    }
    for (const c of kids.flat()) if (c != null && c !== false) n.append(c.nodeType ? c : document.createTextNode(String(c)));
    return n;
  }
  async function api(path, { method = "GET", body } = {}) {
    const r = await fetch(path, {
      method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Requested-With": "watchpost" },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (r.status === 401 && !path.includes("/auth/")) { showLogin(); throw new Error("Signed out"); }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : r.statusText);
    return data;
  }
  let toastTimer;
  function toast(msg) {
    const t = document.getElementById("toast");
    t.textContent = msg; t.classList.add("show");
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), 3500);
  }
  const fail = (e) => toast(e.message || "Something went wrong");
  const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "never");
  function ago(ts) {
    if (!ts) return "never";
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }
  const sevPill = (s) => el("span", { class: "pill " + s }, s);
  const human = (k) => k.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());

  // ---------------------------------------------------------------- login + shell
  function showLogin(msg) {
    clearInterval(timer); closeDrawer();
    const err = el("p", { class: "err", role: "alert" }, msg || "");
    const pw = el("input", { type: "password", autocomplete: "current-password", placeholder: "Password", required: true, "aria-label": "Password" });
    const form = el("form", { class: "login", onsubmit: async (e) => {
      e.preventDefault();
      try { await api("/api/auth/login", { method: "POST", body: { password: pw.value } }); boot(); }
      catch (x) { err.textContent = x.message; }
    } }, el("h1", {}, "Watchpost"), el("p", { class: "muted" }, "Sign in to see how your servers are doing."), pw, el("button", { class: "btn primary" }, "Sign in"), err);
    app.replaceChildren(form); pw.focus();
  }

  const VIEWS = [["servers", "Servers"], ["incidents", "Incidents"], ["baselines", "Learned behavior"], ["settings", "Notifications"]];
  function shell() {
    const nav = el("nav", { class: "rail" },
      el("div", { class: "brand" }, el("img", { src: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230b6e66'/%3E%3Cpath d='M16 6l9 4v6c0 5-4 8.5-9 10-5-1.5-9-5-9-10v-6z' fill='none' stroke='white' stroke-width='2.2'/%3E%3C/svg%3E", width: 26, height: 26, alt: "" }), "Watchpost"),
      VIEWS.map(([id, label]) => el("a", { href: "#/" + id, "data-view": id }, label)),
      el("div", { class: "spacer" }),
      el("a", { onclick: async () => { await api("/api/auth/logout", { method: "POST" }); showLogin(); } }, "Sign out"));
    app.replaceChildren(el("div", { class: "shell" }, nav, el("main", { id: "main" }), el("aside", { id: "drawer", hidden: true, "aria-label": "Incident details" })));
  }

  function route() {
    const h = location.hash;
    let view = "servers";
    if (h.startsWith("#incident-")) { view = "incidents"; openIncident(parseInt(h.slice(10), 10)); }
    else if (h.startsWith("#/")) view = h.slice(2) || "servers";
    if (!VIEWS.some(([id]) => id === view)) view = "servers";
    document.querySelectorAll("nav.rail a[data-view]").forEach((a) => { if (a.dataset.view === view) a.setAttribute("aria-current", "page"); });
    current = { view, refresh: null };
    const main = document.getElementById("main");
    main.replaceChildren();
    ({ servers: viewServers, incidents: viewIncidents, baselines: viewBaselines, settings: viewSettings })[view](main).catch((e) => { if (e.message !== "Signed out") main.replaceChildren(el("p", { class: "err" }, e.message)); });
  }

  // ---------------------------------------------------------------- servers
  async function viewServers(root) {
    const head = el("div"), list = el("div", { class: "list" });
    root.append(head, el("div", { class: "toolbar" }, el("span", { class: "grow" }), el("button", { class: "btn primary", onclick: addServer }, "Add a server")), list);
    async function load() {
      const servers = await api("/api/servers");
      const open = servers.reduce((n, s) => n + s.open_incidents, 0);
      const lost = servers.filter((s) => s.status === "offline");
      let text, bad = false, sub;
      if (!servers.length) { text = "No servers yet."; sub = "Add your first server. It takes about a minute and needs one command."; }
      else if (open) { text = `${open} open incident${open > 1 ? "s" : ""} need a look.`; bad = true; sub = "Open the incident to see what happened and contain it."; }
      else if (lost.length) { text = `${lost[0].name} stopped reporting.`; bad = true; sub = "The agent may be stopped, or the server may be down or rebooting."; }
      else { text = `All ${servers.length} server${servers.length > 1 ? "s are" : " is"} protected.`; sub = "No open incidents. Watchpost is watching quietly."; }
      head.replaceChildren(el("h1", { class: "headline" + (bad ? " bad" : "") }, text), el("p", { class: "subhead" }, sub));
      list.replaceChildren(...servers.map(serverRow));
    }
    current.refresh = load; await load();
  }

  function serverRow(s) {
    const maint = s.maintenance_until && s.maintenance_until > Date.now() / 1000;
    const learning = s.mode === "learning";
    const left = Math.max(0, Math.ceil((s.learning_until - Date.now() / 1000) / 3600));
    const state = s.status === "online" ? (learning ? `Learning, about ${left} h left` : "Active protection") : maint ? "Paused for maintenance" : "Offline";
    const inv = s.inventory || {};
    return el("article", { class: "row" }, el("span", { class: "dot " + s.status, title: s.status }),
      el("div", { class: "grow" },
        el("h3", {}, s.name),
        el("div", { class: "meta" }, el("span", {}, state), el("span", {}, "Last seen " + ago(s.last_seen)), s.os && el("span", {}, s.os), s.agent_version && el("span", {}, "agent " + s.agent_version)),
        el("div", { class: "chips" }, (inv.services || []).map((x) => el("span", { class: "chip" }, x.name + (x.ports.length ? " :" + x.ports.join(",") : ""))),
          inv.watched_count ? el("span", { class: "chip" }, inv.watched_count + " critical files watched") : null),
        el("div", { class: "tools" },
          s.open_incidents ? el("button", { class: "btn small", onclick: () => { filters.status = "open"; filters.q = ""; filters.server_id = s.id; location.hash = "#/incidents"; } }, `${s.open_incidents} open incident${s.open_incidents > 1 ? "s" : ""}`) : null,
          el("button", { class: "btn small ghost", onclick: () => act(`/api/servers/${s.id}/maintenance`, { minutes: maint ? 0 : 15 }, maint ? "Alerts resumed" : "Offline alerts paused for 15 minutes") }, maint ? "Resume alerts" : "Pause offline alerts 15 min"),
          el("button", { class: "btn small ghost", onclick: () => act(`/api/servers/${s.id}/mode`, { mode: learning ? "active" : "learning" }, learning ? "Active protection started" : "Learning restarted") }, learning ? "Start protecting now" : "Re-learn behavior"),
          el("button", { class: "btn small ghost", onclick: () => confirm(`Remove ${s.name}? Its history will be deleted and the agent will stop reporting.`) && act(`/api/servers/${s.id}`, null, "Server removed", "DELETE") }, "Remove"))));
  }
  async function act(path, body, msg, method = "POST") {
    try { await api(path, { method, body }); toast(msg); current.refresh && current.refresh(); } catch (e) { fail(e); }
  }

  async function addServer() {
    const dlg = el("dialog", {}, el("p", {}, "Creating a one-time command…"));
    document.body.append(dlg); dlg.showModal();
    dlg.addEventListener("close", () => dlg.remove());
    try {
      const r = await api("/api/enrollment", { method: "POST" });
      dlg.replaceChildren(el("h2", {}, "Connect a server"),
        el("p", { class: "muted" }, "Run this on the server you want to protect. It installs the agent, connects it here, and starts a 24-hour learning period. The command works once and expires in an hour."),
        el("pre", { class: "cmd" }, r.command),
        !r.secure && el("p", { class: "err" }, "This dashboard is served over plain http. Put it behind HTTPS before connecting real servers."),
        el("div", { class: "toolbar" },
          el("button", { class: "btn primary", onclick: () => navigator.clipboard.writeText(r.command).then(() => toast("Copied")) }, "Copy command"),
          el("button", { class: "btn", onclick: () => dlg.close() }, "Done")));
    } catch (e) { dlg.close(); fail(e); }
  }

  // ---------------------------------------------------------------- incidents
  async function viewIncidents(root) {
    const servers = await api("/api/servers");
    const status = el("select", { "aria-label": "Status", onchange: () => { filters.status = status.value; load(); } },
      [["", "Any status"], ["open", "Open"], ["mitigated", "Mitigated"], ["whitelisted", "Trusted"], ["resolved", "Resolved"]].map(([v, l]) => el("option", { value: v, selected: v === filters.status }, l)));
    const sev = el("select", { "aria-label": "Severity", onchange: () => { filters.severity = sev.value; load(); } },
      [["", "Any severity"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]].map(([v, l]) => el("option", { value: v, selected: v === filters.severity }, l)));
    const srv = el("select", { "aria-label": "Server", onchange: () => { filters.server_id = srv.value; load(); } },
      el("option", { value: "" }, "All servers"), servers.map((s) => el("option", { value: s.id, selected: s.id === filters.server_id }, s.name)));
    let t; const q = el("input", { type: "search", placeholder: "Search incidents or IPs", value: filters.q, "aria-label": "Search", oninput: () => { clearTimeout(t); t = setTimeout(() => { filters.q = q.value; load(); }, 250); } });
    const count = el("p", { class: "subhead" }), list = el("div", { class: "list" });
    root.append(el("h1", { class: "headline" }, "Incidents"), count, el("div", { class: "toolbar" }, status, sev, srv, q), list);
    async function load() {
      const p = new URLSearchParams({ status: filters.status, severity: filters.severity, q: filters.q, server_id: filters.server_id || "", limit: 100 });
      const r = await api("/api/incidents?" + p);
      count.textContent = r.total ? `${r.total} incident${r.total > 1 ? "s" : ""} match.` : "";
      list.replaceChildren(...(r.items.length ? r.items.map(incidentRow) : [el("div", { class: "empty" }, el("strong", {}, "Nothing here"), "No incidents match these filters. Real attacks show up here with a plain-English explanation.")]));
    }
    current.refresh = load; await load();
  }
  function incidentRow(i) {
    const open = () => { location.hash = "#incident-" + i.id; };
    return el("article", { class: `row incident ${i.severity}` + (i.status === "open" ? "" : " closed"), tabindex: 0, role: "button", onclick: open, onkeydown: (e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), open()) },
      el("div", { class: "grow" }, el("h3", {}, i.title), el("p", { class: "muted", style: "margin-top:2px" }, i.what.length > 140 ? i.what.slice(0, 140) + "…" : i.what),
        el("div", { class: "meta" }, sevPill(i.severity), el("span", {}, human(i.status)), el("span", {}, i.server_name), el("span", {}, `${i.event_count} event${i.event_count > 1 ? "s" : ""}`), el("span", {}, "last " + ago(i.last_seen)))));
  }

  // ---------------------------------------------------------------- incident drawer
  function closeDrawer() { const d = document.getElementById("drawer"); if (d) d.hidden = true; clearInterval(drawerTimer); drawerId = null; }
  async function openIncident(id) {
    if (!id) return;
    drawerId = id; clearInterval(drawerTimer);
    await renderDrawer();
    drawerTimer = setInterval(renderDrawer, 3000);
  }
  function evText(e) {
    const d = e.data || {};
    if (e.kind === "agent_online") return d.note;
    return d.command || (d.path && `${d.path} (${d.change || "read by " + d.process})`) || (d.remote_ip && `${d.process || ""} → ${d.remote_ip}${d.remote_port ? ":" + d.remote_port : ""}`) || (d.ip && `${d.user || ""} from ${d.ip}` + (d.failures ? `, after ${d.failures} failed attempts` : "")) || human(e.kind);
  }
  async function renderDrawer() {
    if (!drawerId) return;
    let r;
    try { r = await api("/api/incidents/" + drawerId); } catch (e) { if (e.message !== "Signed out") { fail(e); closeDrawer(); } return; }
    const i = r.incident, d = document.getElementById("drawer");
    const btn = (a) => el("button", { class: "btn " + (a === "block_ip" || a === "kill_process" ? "danger" : a === "resolve" ? "ghost" : ""),
      onclick: async (ev) => { ev.target.disabled = true; try { const x = await api(`/api/incidents/${i.id}/actions`, { method: "POST", body: { action: a } }); toast(x.message); } catch (e) { fail(e); } renderDrawer(); current.refresh && current.refresh(); } }, r.labels[a]);
    d.replaceChildren(
      el("button", { class: "btn small close", onclick: () => { history.replaceState(null, "", "#/incidents"); closeDrawer(); } }, "Close"),
      el("div", { class: "meta row", style: "padding:0;border:0;gap:8px 12px;flex-wrap:wrap" }, sevPill(i.severity), el("span", { class: "pill neutral" }, human(i.status)), el("span", { class: "muted" }, i.server_name)),
      el("h2", {}, i.title),
      el("div", { class: "block" }, el("h3", {}, "What happened"), el("p", {}, i.what)),
      el("div", { class: "block" }, el("h3", {}, "Why it matters"), el("p", {}, i.why)),
      i.attacker_ip && el("div", { class: "block" }, el("h3", {}, "Source address"), el("code", { class: "mono" }, i.attacker_ip)),
      el("div", { class: "block" }, el("h3", {}, "What you can do"),
        r.available.length ? el("div", { class: "actions" }, r.available.map(btn)) : el("p", { class: "muted" }, "No further actions are available for this incident."),
        r.actions.length ? el("ul", { class: "log" }, r.actions.map((a) => el("li", {}, a.line))) : null),
      el("div", { class: "block" }, el("h3", {}, `Timeline (${i.event_count} event${i.event_count > 1 ? "s" : ""}, first ${when(i.first_seen)})`),
        el("ul", { class: "timeline" }, r.events.map((e) => el("li", { class: e.severity }, el("div", { class: "when" }, `${when(e.ts)}, ${human(e.kind)}`), el("div", {}, el("code", {}, String(evText(e)).slice(0, 400))))))));
    d.hidden = false;
  }

  // ---------------------------------------------------------------- learned behavior
  async function viewBaselines(root) {
    const servers = await api("/api/servers");
    root.append(el("h1", { class: "headline" }, "Learned behavior"), el("p", { class: "subhead" }, "Everything Watchpost treats as normal for a server. Remove an entry and the same behavior will raise an alert next time."));
    if (!servers.length) { root.append(el("div", { class: "empty" }, el("strong", {}, "No servers yet"), "Add a server and its normal behavior will appear here after it starts learning.")); return; }
    const sel = el("select", { "aria-label": "Server", onchange: () => load() }, servers.map((s) => el("option", { value: s.id }, s.name)));
    const list = el("div", { class: "list" });
    root.append(el("div", { class: "toolbar" }, sel), list);
    const KIND = { exec: "Program started by a service", outbound: "Outbound connection", metadata: "Cloud metadata access", fileread: "Secret file read", login: "Admin login pattern" };
    async function load() {
      const rows = await api(`/api/servers/${sel.value}/baselines`);
      list.replaceChildren(...(rows.length ? rows.map((b) => el("article", { class: "row" }, el("div", { class: "grow" }, el("h3", {}, b.label || b.key), el("div", { class: "meta" }, el("span", {}, KIND[b.kind] || b.kind), el("span", {}, b.source === "whitelist" ? "Trusted by you" : "Learned"), el("span", {}, "seen " + b.hits + "×, last " + ago(b.last_seen)))),
        el("button", { class: "btn small ghost", onclick: async () => { try { await api("/api/baselines/" + b.id, { method: "DELETE" }); toast("Removed"); load(); } catch (e) { fail(e); } } }, "Remove"))) : [el("div", { class: "empty" }, el("strong", {}, "Nothing learned yet"), "Normal behavior shows up here as the agent observes the server.")]));
    }
    await load();
  }

  // ---------------------------------------------------------------- settings
  const HINTS = {
    telegram: "Create a bot with @BotFather, send it a message, then enter the bot token and your chat ID. Buttons work through long-polling, so no public URL is needed. Add allowed user IDs (comma separated) when using a group chat.",
    slack: () => `Create an Incoming Webhook. To enable the Block/Terminate buttons, add your app's signing secret and set its Interactivity request URL to ${meta.public_url}/api/v1/integrations/slack/interact.`,
    discord: "Paste a channel webhook URL. Alerts include one-tap action links.",
    email: "Alerts include one-tap action links, so use a mailbox only you can read.",
    webhook: "Receives JSON with action links. If you set a secret, requests carry an X-Watchpost-Signature HMAC-SHA256 header.",
  };
  async function viewSettings(root) {
    const [chs, types, prefs] = await Promise.all([api("/api/channels"), api("/api/channel-types"), api("/api/preferences")]);
    root.append(el("h1", { class: "headline" }, "Notifications"), el("p", { class: "subhead" }, "Choose where alerts go and when they are allowed to wake you."));
    root.append(el("h2", { class: "section" }, "Channels"));
    const list = el("div", { class: "list" }, ...(chs.length ? chs.map((c) => el("article", { class: "row" }, el("div", { class: "grow" }, el("h3", {}, c.name), el("div", { class: "meta" }, el("span", {}, human(c.type)), ...Object.entries(c.config).filter(([k]) => /token|url|chat_id|to$/.test(k)).map(([k, v]) => el("span", { class: "mono" }, v)))),
      el("button", { class: "btn small", onclick: async () => { try { await api(`/api/channels/${c.id}/test`, { method: "POST" }); toast("Test alert sent"); } catch (e) { fail(e); } } }, "Send test"),
      el("button", { class: "btn small ghost", onclick: async () => { if (confirm("Remove this channel?")) { await api("/api/channels/" + c.id, { method: "DELETE" }); route(); } } }, "Remove"))) : [el("div", { class: "empty" }, el("strong", {}, "No channels yet"), "Add Telegram or Slack to get alerts with one-tap containment buttons.")]));
    root.append(list);

    const type = el("select", { "aria-label": "Channel type" }, Object.keys(types).map((t) => el("option", { value: t }, human(t))));
    const fields = el("div", { class: "grid", style: "display:grid;gap:12px" }), hint = el("p", { class: "muted" });
    const name = el("input", { placeholder: "Name (optional)", "aria-label": "Name" });
    function drawFields() {
      const t = type.value, spec = types[t];
      hint.textContent = typeof HINTS[t] === "function" ? HINTS[t]() : HINTS[t];
      fields.replaceChildren(...[...spec.required, ...spec.optional].map((f) => el("label", { class: "field" }, human(f) + (spec.required.includes(f) ? "" : " (optional)"),
        el("input", { name: f, type: /password|secret|token/.test(f) ? "password" : "text", required: spec.required.includes(f), autocomplete: "off" }))));
    }
    type.addEventListener("change", drawFields); drawFields();
    const form = el("form", { class: "grid card", style: "margin-top:16px", onsubmit: async (e) => {
      e.preventDefault();
      const config = {}; fields.querySelectorAll("input").forEach((i) => { if (i.value) config[i.name] = i.value; });
      try { await api("/api/channels", { method: "POST", body: { type: type.value, name: name.value, config } }); toast("Channel added"); route(); } catch (x) { fail(x); }
    } }, el("h3", {}, "Add a channel"), type, name, hint, fields, el("div", {}, el("button", { class: "btn primary" }, "Add channel")));
    root.append(form);

    root.append(el("h2", { class: "section" }, "When to notify"));
    const min = el("select", { "aria-label": "Minimum severity" }, [["low", "Low and above"], ["medium", "Medium and above (recommended)"], ["high", "High and critical only"]].map(([v, l]) => el("option", { value: v, selected: v === prefs.min_severity }, l)));
    const qe = el("input", { type: "checkbox", checked: prefs.quiet_enabled === "1" });
    const qs = el("input", { type: "time", value: prefs.quiet_start }), qn = el("input", { type: "time", value: prefs.quiet_end }), tz = el("input", { value: prefs.timezone, placeholder: "Asia/Dhaka" });
    root.append(el("form", { class: "grid card", onsubmit: async (e) => {
      e.preventDefault();
      try { await api("/api/preferences", { method: "PUT", body: { min_severity: min.value, quiet_enabled: qe.checked ? "1" : "0", quiet_start: qs.value, quiet_end: qn.value, timezone: tz.value } }); toast("Saved"); } catch (x) { fail(x); }
    } }, el("label", { class: "field" }, "Send alerts for", min),
      el("label", { class: "field", style: "display:flex;gap:8px;align-items:center" }, qe, "Use quiet hours for low and medium alerts"),
      el("div", { style: "display:flex;gap:12px;flex-wrap:wrap" }, el("label", { class: "field" }, "From", qs), el("label", { class: "field" }, "Until", qn), el("label", { class: "field" }, "Timezone", tz)),
      el("p", { class: "muted" }, "High and critical alerts are always delivered, day or night."), el("div", {}, el("button", { class: "btn primary" }, "Save"))));
  }

  // ---------------------------------------------------------------- boot
  async function boot() {
    try { meta = await api("/api/auth/me"); } catch { return showLogin(); }
    shell(); route();
    clearInterval(timer);
    timer = setInterval(() => { if (!document.hidden && current.refresh) current.refresh().catch(() => {}); }, 5000);
  }
  window.addEventListener("hashchange", () => { if (document.getElementById("main")) route(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  boot();
})();
