from __future__ import annotations

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ModelGate MCP — Governance control room</title>
<style>
:root { color-scheme: light; --bg:#f5f8f7; --card:#fff; --ink:#12241f; --muted:#4d625c; --line:#d6e4df; --accent:#0f766e; --accent2:#1d4ed8; --warn:#b45309; --ok:#15803d; --bad:#b91c1c; }
* { box-sizing: border-box; }
body { margin:0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color:var(--ink); background: radial-gradient(900px 500px at 90% -10%, #d9f4ee, transparent 60%), var(--bg); }
header { display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap; padding:18px 28px; border-bottom:1px solid var(--line); background:rgba(255,255,255,.86); backdrop-filter: blur(8px); position:sticky; top:0; z-index:5; }
.brand { display:flex; align-items:center; gap:12px; }
.logo { width:38px; height:38px; border-radius:12px; background:linear-gradient(135deg,#0f766e,#1d4ed8); color:#fff; display:grid; place-items:center; font-weight:700; }
h1 { font-size:18px; margin:0; letter-spacing:-.02em; }
.brand p { margin:2px 0 0; color:var(--muted); font-size:12px; }
main { max-width:1180px; margin:0 auto; padding:24px; }
.auth { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
input { height:40px; border:1px solid var(--line); border-radius:10px; padding:0 12px; font-family:ui-monospace,Consolas,monospace; font-size:12px; min-width:240px; background:#fff; color:var(--ink); }
button { height:40px; border:1px solid var(--line); border-radius:10px; padding:0 14px; background:#fff; color:var(--ink); font-weight:600; cursor:pointer; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.small { height:32px; padding:0 10px; font-size:12px; }
.status { font-size:12px; padding:6px 10px; border-radius:999px; background:#e6f7f4; color:#0f766e; font-family:ui-monospace,Consolas,monospace; }
.status.off { background:#fee2e2; color:#991b1b; }
.stats { display:grid; grid-template-columns:repeat(6,minmax(0,1fr)); gap:12px; margin:8px 0 22px; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:14px 16px; box-shadow:0 10px 24px -22px rgba(15,118,110,.5); }
.stat span { display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.08em; font-family:ui-monospace,Consolas,monospace; }
.stat strong { display:block; margin-top:6px; font-size:26px; letter-spacing:-.03em; }
section { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:18px; margin-bottom:18px; box-shadow:0 16px 40px -34px rgba(15,118,110,.55); }
section h2 { margin:0 0 4px; font-size:16px; }
section .sub { margin:0 0 12px; color:var(--muted); font-size:12px; }
table { width:100%; border-collapse:collapse; font-size:12.5px; }
th { text-align:left; padding:10px 8px; color:var(--muted); font-family:ui-monospace,Consolas,monospace; font-size:10px; letter-spacing:.08em; text-transform:uppercase; border-bottom:1px solid var(--line); }
td { padding:10px 8px; border-bottom:1px solid #edf4f1; vertical-align:top; }
tr:last-child td { border-bottom:none; }
code, .mono { font-family:ui-monospace,Consolas,monospace; font-size:11.5px; }
.badge { display:inline-block; padding:3px 8px; border-radius:999px; font-family:ui-monospace,Consolas,monospace; font-size:10px; border:1px solid var(--line); background:#f8fafc; }
.badge.production { background:#dcfce7; color:#166534; border-color:#86efac; }
.badge.candidate { background:#dbeafe; color:#1d4ed8; border-color:#93c5fd; }
.badge.archived { background:#f1f5f9; color:#475569; }
.empty { color:var(--muted); font-size:12.5px; padding:10px 0; }
.hidden { display:none !important; }
pre { white-space:pre-wrap; word-break:break-word; background:#f8fbfa; border:1px solid var(--line); border-radius:12px; padding:14px; font-family:ui-monospace,Consolas,monospace; font-size:11.5px; line-height:1.6; max-height:420px; overflow:auto; }
dialog { width:min(820px, calc(100vw - 32px)); max-height:calc(100vh - 64px); border:1px solid var(--line); border-radius:16px; padding:0; background:#fff; }
dialog::backdrop { background:rgba(15,23,42,.42); }
.dialog-head { display:flex; justify-content:space-between; align-items:center; padding:14px 18px; border-bottom:1px solid var(--line); }
.dialog-body { padding:16px 18px; overflow:auto; }
.error { color:#b91c1c; font-size:12px; margin:8px 0 0; }
footer { color:var(--muted); font-size:11px; text-align:center; padding:8px 0 28px; }
@media (max-width: 820px) { .stats { grid-template-columns:repeat(2,minmax(0,1fr)); } main { padding:16px; } input { min-width:160px; } table { display:block; overflow-x:auto; } }
</style>
</head>
<body>
<header>
  <div class="brand"><div class="logo">MG</div><div><h1>ModelGate MCP</h1><p>ML governance &amp; provenance control room</p></div></div>
  <form class="auth" id="auth-form">
    <input id="token-input" type="password" placeholder="Paste bearer token" autocomplete="off" aria-label="Bearer token" required>
    <button class="primary" type="submit">Connect</button>
    <button type="button" id="sign-out" class="hidden">Sign out</button>
    <span class="status off" id="connection">Not connected</span>
  </form>
</header>
<main>
  <p class="error" id="error" role="alert" hidden></p>
  <div class="stats">
    <div class="stat"><span>Datasets</span><strong id="stat-datasets">—</strong></div>
    <div class="stat"><span>Runs</span><strong id="stat-runs">—</strong></div>
    <div class="stat"><span>Models</span><strong id="stat-models">—</strong></div>
    <div class="stat"><span>Production</span><strong id="stat-production">—</strong></div>
    <div class="stat"><span>Evaluations</span><strong id="stat-evals">—</strong></div>
    <div class="stat"><span>Policies</span><strong id="stat-policies">—</strong></div>
  </div>
  <section>
    <h2>Models</h2><p class="sub">Immutable versions and their current promotion stage.</p>
    <div id="models"></div>
  </section>
  <section>
    <h2>Recent runs</h2><p class="sub">Experiment snapshots recorded through MCP.</p>
    <div id="runs"></div>
  </section>
  <section>
    <h2>Audit trail</h2><p class="sub">Append-only mutations and promotion decisions.</p>
    <div id="audit"></div>
  </section>
</main>
<footer>ModelGate MCP · token stays in this tab only · read-only dashboard</footer>
<dialog id="card-dialog"><div class="dialog-head"><strong id="card-title">Model card</strong><button type="button" id="card-close">Close</button></div><div class="dialog-body"><pre id="card-body"></pre></div></dialog>
<script>
(function () {
  "use strict";
  var KEY = "modelgate.token";
  var token = "";
  try { token = sessionStorage.getItem(KEY) || ""; } catch (e) { token = ""; }
  function byId(id) { return document.getElementById(id); }
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") { node.textContent = attrs[k]; } else if (k === "className") { node.className = attrs[k]; } else if (k === "attrs" && attrs[k] && typeof attrs[k] === "object") { Object.keys(attrs[k]).forEach(function (a) { node.setAttribute(a, attrs[k][a]); }); } else if (attrs[k] !== false && attrs[k] !== null && attrs[k] !== undefined) { node.setAttribute(k, attrs[k]); }
    });
    (children || []).forEach(function (child) { if (child) { node.appendChild(child); } });
    return node;
  }
  function showError(message) { var e = byId("error"); e.textContent = message || ""; e.hidden = !message; }
  function setConnected(ok) {
    var s = byId("connection"); s.textContent = ok ? "Connected" : "Not connected"; s.className = "status" + (ok ? "" : " off");
    byId("sign-out").className = ok ? "" : "hidden";
  }
  function badge(stage) { return el("span", { className: "badge " + (stage || ""), text: stage || "—" }); }
  function resetView() {
    ["stat-datasets", "stat-runs", "stat-models", "stat-production", "stat-evals", "stat-policies"].forEach(function (id) { byId(id).textContent = "—"; });
    ["models", "runs", "audit"].forEach(function (id) { byId(id).replaceChildren(); });
    var dialog = byId("card-dialog"); if (dialog.open) { dialog.close(); }
    byId("card-body").textContent = "";
  }
  async function api(path) {
    var res = await fetch(path, { headers: { Authorization: "Bearer " + token }, cache: "no-store" });
    if (res.status === 401) {
      token = ""; try { sessionStorage.removeItem(KEY); } catch (e) {}
      setConnected(false); resetView(); throw new Error("unauthorized");
    }
    if (!res.ok) { var body = {}; try { body = await res.json(); } catch (e) {} throw new Error(body.message || body.detail || body.error || ("HTTP " + res.status)); }
    return res.json();
  }
  function table(headers, rows, emptyText) {
    if (!rows.length) { return el("div", { className: "empty", text: emptyText }); }
    var thead = el("thead", {}, [el("tr", {}, headers.map(function (h) { return el("th", { text: h }); }))]);
    var tbody = el("tbody", {}, rows.map(function (cells) { return el("tr", {}, cells.map(function (cell) { return el("td", {}, [cell]); })); }));
    return el("table", {}, [thead, tbody]);
  }
  function renderModels(data) {
    var rows = (data.items || []).map(function (m) {
      var latest = m.latest_version || {};
      var btn = el("button", { className: "small", text: "View card", attrs: { type: "button" } });
      btn.addEventListener("click", function () { openCard(m.name, latest.version); });
      return [
        el("strong", { text: m.name }), el("span", { text: m.task || "—" }),
        el("span", { className: "mono", text: latest.version ? ("v" + latest.version) : "—" }),
        badge(latest.stage), el("span", { className: "mono", text: latest.framework || "—" }), btn,
      ];
    });
    var root = byId("models"); root.replaceChildren(table(["Model", "Task", "Latest", "Stage", "Framework", ""], rows, "No models registered yet."));
  }
  function renderRuns(data) {
    var rows = (data.items || []).map(function (r) {
      var metrics = r.metrics || {}; var keys = Object.keys(metrics).slice(0, 3);
      return [
        el("span", { className: "mono", text: r.id }), el("strong", { text: r.experiment }), el("span", { text: r.name }),
        el("span", { className: "mono", text: r.code_version || "—" }),
        el("span", { className: "mono", text: keys.map(function (k) { return k + "=" + metrics[k]; }).join(", ") || "—" }),
      ];
    });
    var root = byId("runs"); root.replaceChildren(table(["Run", "Experiment", "Name", "Code", "Metrics"], rows, "No runs logged yet."));
  }
  function renderAudit(data) {
    var rows = (data.items || []).map(function (a) {
      return [el("span", { className: "mono", text: (a.created_at || "").replace("T", " ").slice(0, 19) }), el("strong", { text: a.actor }), el("span", { text: a.role }), el("span", { className: "mono", text: a.action }), el("span", { className: "mono", text: a.entity_id })];
    });
    var root = byId("audit"); root.replaceChildren(table(["When (UTC)", "Actor", "Role", "Action", "Entity"], rows, "No audit events yet."));
  }
  async function refresh() {
    if (!token) { setConnected(false); return; }
    try {
      var results = await Promise.all([api("/api/overview"), api("/api/models"), api("/api/runs?limit=20"), api("/api/audit?limit=30")]);
      var overview = results[0], counts = overview.counts || {};
      byId("stat-datasets").textContent = counts.datasets || 0; byId("stat-runs").textContent = counts.runs || 0;
      byId("stat-models").textContent = counts.models || 0; byId("stat-production").textContent = counts.production_models || 0;
      byId("stat-evals").textContent = counts.evaluations || 0; byId("stat-policies").textContent = counts.policies || 0;
      renderModels(results[1]); renderRuns(results[2]); renderAudit(results[3]);
      setConnected(true); showError("");
    } catch (err) {
      setConnected(false);
      showError(err.message === "unauthorized" ? "Token was rejected or revoked. Enter a valid bearer token." : ("Could not load the ledger: " + err.message));
    }
  }
  async function openCard(name, version) {
    try {
      var suffix = version ? ("?version=" + encodeURIComponent(version)) : "";
      var data = await api("/api/card/" + encodeURIComponent(name) + suffix);
      byId("card-title").textContent = "Model card — " + name + (version ? (" v" + version) : "");
      byId("card-body").textContent = data.markdown || "";
      byId("card-dialog").showModal();
    } catch (err) { showError("Could not load model card: " + err.message); }
  }
  byId("auth-form").addEventListener("submit", function (event) {
    event.preventDefault(); token = byId("token-input").value.trim();
    if (!token) { return; }
    try { sessionStorage.setItem(KEY, token); } catch (e) {}
    refresh();
  });
  byId("sign-out").addEventListener("click", function () { token = ""; try { sessionStorage.removeItem(KEY); } catch (e) {} setConnected(false); resetView(); showError(""); });
  byId("card-close").addEventListener("click", function () { byId("card-dialog").close(); });
  if (token) { refresh(); } else { setConnected(false); }
})();
</script>
</body>
</html>
"""
