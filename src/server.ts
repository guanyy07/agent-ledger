import { randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import { diffRuns } from "./diff.js";
import { doctor } from "./doctor.js";
import { getView, loadViewStore, viewsPath } from "./query.js";
import { resumePlan } from "./replay.js";
import { stats } from "./stats.js";
import { IndexVerificationError, LedgerIndex } from "./sqlite-index.js";
import type { LedgerStore } from "./store.js";

/**
 * Local web console: one static HTML page + a small JSON API, served by
 * node:http with zero dependencies. Binds to 127.0.0.1 by default — this is
 * a local-first tool, the ledger never leaves the machine unless you
 * explicitly export a replay bundle.
 *
 *   GET  /                        console UI (health+stats / runs / timeline / approvals / diff)
 *   GET  /api/health              run/event/pending-approval counts
 *   GET  /api/stats?since=&until= aggregate stats report (read-only)
 *   GET  /api/doctor              whole-store integrity report (read-only)
 *   GET  /api/runs                run list
 *   GET  /api/runs/:id            meta + events + verify + resume plan
 *   GET  /api/diff?a=<id>&b=<id>  trajectory diff
 *   GET  /api/views               saved views (read-only list)
 *   GET  /api/views/:name         one saved view (spec + queryHash)
 *   GET  /api/views/:name/run     execute it over the SQLite index
 *   GET  /api/approvals           approval queue
 *   POST /api/approvals/:id       {granted: boolean}
 *   POST /api/runs/:id/fork       {atSeq?: number, name?: string}
 *
 * Binding to 127.0.0.1 alone does not keep the browser out: this console
 * can grant require_approval tool calls, so every request's Host must be
 * a loopback name (or an explicitly allowed host) — a DNS-rebinding
 * domain resolving to 127.0.0.1 would otherwise be same-origin with the
 * console in the victim's browser, able to read the approval queue
 * (learning the random ids) and POST grants. State-changing POSTs
 * additionally require a same-origin Origin (when the browser sends
 * one), which stops plain cross-site CSRF simple requests. Non-browser
 * local clients send no Origin and keep working.
 */

export interface ConsoleServerOptions {
  /**
   * Extra Host names to accept beyond loopback (`localhost`, `127.0.0.0/8`,
   * `::1`) — e.g. the hostname of a reverse proxy / tunnel you put in
   * front of the console yourself. Hostnames only, no port. Anything not
   * listed is refused with 403, whatever it resolves to.
   */
  allowedHosts?: string[];
}

/** Hostname from a Host header value (`name[:port]`, `[ipv6][:port]`), or null. */
function hostHeaderName(host: string | undefined): string | null {
  if (!host) return null;
  const m = /^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::\d{1,5})?$/.exec(host.trim());
  if (!m) return null;
  return m[1].replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
}

function isLoopbackName(name: string): boolean {
  if (name === "localhost" || name === "::1") return true;
  const v4 = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(name);
  return v4 !== null && v4.slice(1).every((o) => Number(o) <= 255);
}

/**
 * Per-response CSP nonce. Only a strict base64url-ish charset is
 * accepted, so a caller-supplied nonce can never break out of the
 * attribute / header it is interpolated into (no quote, angle bracket
 * or whitespace can reach the page). Anything else throws.
 */
const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
function checkNonce(nonce: string): string {
  if (!NONCE_RE.test(nonce)) throw new TypeError("invalid CSP nonce");
  return nonce;
}
export function newConsoleNonce(): string {
  return randomBytes(18).toString("base64url");
}
/** CSP for the console page: nonce-only script/style, no unsafe-inline. */
export function consoleCsp(nonce: string): string {
  const n = checkNonce(nonce);
  return `default-src 'self'; script-src 'nonce-${n}'; style-src 'nonce-${n}'; ` +
    "img-src data:; connect-src 'self'; base-uri 'none'; " +
    "frame-ancestors 'none'; form-action 'none'";
}

export function consoleHtml(nonce: string = newConsoleNonce()): string {
  const n = checkNonce(nonce);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-ledger console</title>
<meta name="description" content="Local-first agent execution and replay console">
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='22' fill='%23fb923c'/><text x='50' y='70' font-size='58' text-anchor='middle' font-family='monospace' font-weight='bold' fill='%23080b14'>a</text></svg>">
<style nonce="${n}">
:root{color-scheme:dark;--bg:#080b14;--panel:#0d1220;--panel2:#111827;--text:#f1f5f9;--muted:#94a3b8;--line:#1e293b;--accent:#fb923c;--accent2:#f43f5e;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--info:#7dd3fc}
html[data-theme=light]{color-scheme:light;--bg:#f6f7fb;--panel:#ffffff;--panel2:#f1f5f9;--text:#0f172a;--muted:#64748b;--line:#e2e8f0}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(900px 480px at 88% -10%,rgba(251,146,60,.20),transparent),radial-gradient(700px 420px at -10% 0%,rgba(244,63,94,.14),transparent),var(--bg);color:var(--text);font:15px/1.6 ui-sans-system,system-ui,-apple-system,"Segoe UI",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 22px 64px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.brand{display:flex;gap:14px;align-items:center}.mark{width:48px;height:48px;border-radius:14px;background:linear-gradient(135deg,var(--accent),var(--accent2));display:grid;place-items:center;font:800 26px ui-monospace,monospace;color:#0b0f1a}
h1{font-size:26px;margin:0;letter-spacing:-.02em}h1 .muted{font-weight:500}.tagline{color:var(--muted);margin:2px 0 0}
h2{font-size:17px;margin:0 0 4px}h3{font-size:14px;margin:16px 0 6px}.sub{color:var(--muted);font-size:13px;margin:0 0 14px}
.card.unhealthy{border-color:var(--bad);box-shadow:0 0 0 1px var(--bad),0 18px 50px rgba(0,0,0,.25)}
#health ul{margin:8px 0;padding-left:20px}
.card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:18px;padding:20px;margin-top:18px;box-shadow:0 18px 50px rgba(0,0,0,.25)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-top:22px}
.stat{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:16px;padding:16px 18px}
.stat b{font-size:28px;display:block;line-height:1.1}.stat span{color:var(--muted);font-size:13px}
.stat.pending b{color:var(--warn)}.stat.ok b{color:var(--ok)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
button,input,select{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 13px}
button{cursor:pointer;font-weight:600}button:hover{border-color:var(--accent)}
button.primary{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#0b0f1a;border:0}
button.deny:hover{border-color:var(--bad);color:var(--bad)}
input[type=search]{min-width:260px;flex:1}
table{border-collapse:collapse;width:100%;font-size:13.5px}th{color:var(--muted);text-align:left;font-weight:600}
td,th{border-bottom:1px solid var(--line);padding:8px 10px;vertical-align:top}tr:last-child td{border-bottom:0}
tbody tr:hover{background:rgba(148,163,184,.07)}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}code{font-size:12.5px;word-break:break-all}
pre{overflow:auto;background:rgba(148,163,184,.08);border:1px solid var(--line);border-radius:12px;padding:14px;font-size:12.5px}
.badge{display:inline-block;padding:1px 9px;border-radius:999px;border:1px solid var(--line);font-size:12px;font-weight:700}
.badge.running{color:var(--info);border-color:var(--info)}.badge.finished{color:var(--ok);border-color:var(--ok)}
.badge.failed{color:var(--bad);border-color:var(--bad)}.badge.forked{color:var(--warn);border-color:var(--warn)}
.badge.pending{color:var(--warn);border-color:var(--warn)}.badge.approved{color:var(--ok);border-color:var(--ok)}.badge.denied{color:var(--bad);border-color:var(--bad)}
.kind{font-family:ui-monospace,monospace;font-size:12px;padding:1px 8px;border-radius:6px;background:rgba(251,146,60,.14);color:var(--accent);white-space:nowrap}
.fatal{color:var(--bad);font-weight:700}.warn{color:var(--warn)}.ok{color:var(--ok)}.muted{color:var(--muted)}
.empty{border:1px dashed var(--line);border-radius:12px;padding:22px;text-align:center;color:var(--muted)}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;background:rgba(148,163,184,.12);margin-right:6px;font-size:13px}
.gap-b{margin-bottom:14px}.gap-t{margin-top:14px}footer.foot{margin-top:28px;font-size:13px}a.accent{color:var(--accent)}
.live{display:inline-flex;align-items:center;gap:7px;color:var(--muted);font-size:13px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 0 rgba(74,222,128,.6);animation:pulse 2s infinite}
@keyframes pulse{70%{box-shadow:0 0 0 8px rgba(74,222,128,0)}100%{box-shadow:0 0 0 0 rgba(74,222,128,0)}}
@media(prefers-reduced-motion:reduce){.dot{animation:none}}
@media(max-width:720px){table{font-size:12.5px}td,th{padding:7px 6px}input[type=search]{min-width:160px}}
</style></head><body><div class="wrap">
<header>
  <div class="brand"><div class="mark">a</div><div>
    <h1>agent-ledger <span class="muted">local console</span></h1>
    <p class="tagline">What did the agent do, what was it allowed to do, and where did it diverge?</p>
  </div></div>
  <div class="row"><span class="live"><span class="dot"></span><span id="status">loading…</span></span>
  <button data-action="theme" title="toggle theme">◐ theme</button>
  <button class="primary" data-action="refresh">↻ refresh</button></div>
</header>

<div class="stats">
  <div class="stat"><b id="stat-runs">–</b><span>runs in ledger</span></div>
  <div class="stat pending"><b id="stat-pending">–</b><span>pending approvals</span></div>
  <div class="stat ok"><b id="stat-events">–</b><span>events recorded</span></div>
  <div class="stat"><b>127.0.0.1</b><span>local only · zero deps</span></div>
</div>

<div class="card" id="health-panel">
  <h2>Store health &amp; stats</h2><p class="sub">doctor integrity verdict + aggregate stats — read-only, nothing is repaired from here</p>
  <div id="health">…</div>
</div>

<div class="card">
  <h2>Approvals</h2><p class="sub">require_approval queue — decisions fail closed on timeout</p>
  <div id="approvals">…</div>
</div>

<div class="card">
  <h2>Runs</h2><p class="sub">hash-chained, append-only, secrets redacted before disk</p>
  <div class="row gap-b">
    <input id="search" type="search" placeholder="search runs (name / id / label)">
    <select id="status-filter"><option value="">any status</option><option>running</option><option>finished</option><option>failed</option><option>forked</option></select>
  </div>
  <div id="runs">…</div>
</div>

<div class="card">
  <h2>Saved views</h2><p class="sub">named structured queries over the SQLite index — read-only here; create with <code>agent-ledger views save</code></p>
  <div id="views">…</div>
  <div id="view-result" class="gap-t"></div>
</div>

<div class="card">
  <h2>Timeline <span id="tl-title" class="muted"></span></h2>
  <p class="sub">live tail via SSE — new events append as they land</p>
  <div id="timeline" class="empty">select a run above to inspect its timeline</div>
</div>

<div class="card">
  <h2>Trajectory diff</h2><p class="sub">first fork point, downstream cascade folded away</p>
  <div class="row"><select id="diff-a"></select><span class="muted">→</span><select id="diff-b"></select>
  <button class="primary" data-action="diff">diff</button></div>
  <div id="diff" class="gap-t"></div>
</div>

<footer class="muted foot">
  agent-ledger · local-first agent execution &amp; replay ·
  <a href="https://github.com/guanyy07/agent-ledger" class="accent">GitHub</a> ·
  <a href="https://guanyy07.github.io/agent-ledger/" class="accent">website</a>
</footer>
</div>
<script nonce="${n}">
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path,opts){const r=await fetch(path,opts);if(!r.ok)throw new Error(await r.text());return r.json()}
function toggleTheme(){const h=document.documentElement;const next=h.dataset.theme==="light"?"dark":"light";h.dataset.theme=next;try{localStorage.setItem("aledger-theme",next)}catch(e){}}
try{const t=localStorage.getItem("aledger-theme");if(t)document.documentElement.dataset.theme=t}catch(e){}
let tailSource=null;
// Read-only stats/doctor panel. Every data-derived string (tool names,
// error messages, doctor findings — all attacker-controllable via the
// ledger) goes through esc() before innerHTML; nothing from the data is
// placed in an attribute or inline-handler context. A failed load shows
// the error, never blank or fabricated numbers.
async function loadHealth(){
  try{
    const [st,doc]=await Promise.all([api("/api/stats"),api("/api/doctor")]);
    const pct=r=>r==null?"n/a":(r*100).toFixed(1)+"%";
    const byStatus=Object.entries(st.runs.byStatus).filter(([,v])=>v>0)
      .map(([k,v])=>'<span class="pill">'+esc(k)+" "+esc(v)+"</span>").join("");
    const findings=doc.issues.filter(i=>i.severity!=="info").slice(0,5);
    const tools=st.tools.slice(0,8);
    const errs=st.errors.top.slice(0,5);
    $("health-panel").classList.toggle("unhealthy",!doc.ok);
    $("health").innerHTML=
      "<p>"+(doc.ok?'<span class="pill ok">doctor: healthy</span>'
        :'<span class="pill fatal">doctor: UNHEALTHY</span>')+
      ' <span class="pill'+(doc.summary.errors?" fatal":"")+'">errors '+esc(doc.summary.errors)+"</span>"+
      ' <span class="pill'+(doc.summary.warnings?" warn":"")+'">warnings '+esc(doc.summary.warnings)+"</span>"+
      ' <span class="pill">info '+esc(doc.summary.infos)+"</span>"+
      ' <span class="pill">index '+esc(doc.index.status)+"</span></p>"+
      (findings.length?("<ul>"+findings.map(i=>'<li><span class="'+(i.severity==="error"?"fatal":"warn")+'">'+
        esc(i.severity)+"</span> <code>"+esc(i.code)+"</code> "+esc(i.message)+"</li>").join("")+"</ul>"):"")+
      '<p><span class="pill">runs '+esc(st.runs.total)+"</span>"+byStatus+
      '<span class="pill">events '+esc(st.events.total)+"</span>"+
      '<span class="pill">error events '+esc(st.errors.total)+"</span></p>"+
      (st.coverage.unreadableRuns.length
        ?'<p class="warn">'+esc(st.coverage.unreadableRuns.length)+
          " unreadable run(s) excluded from stats — see doctor findings</p>":"")+
      "<h3>Tools by calls (failure rate over recorded results)</h3>"+
      (tools.length?("<table><thead><tr><th>tool</th><th>calls</th><th>results</th><th>failures</th><th>failure rate</th></tr></thead><tbody>"+
        tools.map(t=>"<tr><td><span class=kind>"+esc(t.tool)+"</span></td><td>"+esc(t.calls)+"</td><td>"+
          esc(t.results)+"</td><td>"+esc(t.failures)+(t.denied?" ("+esc(t.denied)+" denied)":"")+
          "</td><td>"+pct(t.failureRate)+"</td></tr>").join("")+"</tbody></table>")
        :'<p class="muted">no tool calls recorded</p>')+
      "<h3>Top errors</h3>"+
      (errs.length?("<table><thead><tr><th>count</th><th>kind</th><th>tool</th><th>recorded message</th></tr></thead><tbody>"+
        errs.map(g=>"<tr><td>"+esc(g.count)+"×</td><td>"+esc(g.kind)+"</td><td>"+esc(g.tool||"—")+
          "</td><td>"+esc(g.message??"(no error message recorded)")+"</td></tr>").join("")+"</tbody></table>")
        :'<p class="muted">no error events recorded</p>');
  }catch(e){
    $("health-panel").classList.remove("unhealthy");
    $("health").innerHTML='<p class="fatal">failed to load stats/doctor: '+esc(e.message)+"</p>";
  }
}
async function load(){
  loadHealth();
  const q=encodeURIComponent($("search").value||""),st=encodeURIComponent($("status-filter").value||"");
  const [runs,approvals,views]=await Promise.all([api("/api/runs?q="+q+"&status="+st),api("/api/approvals"),api("/api/views").catch(()=>[])]);
  $("views").innerHTML=views.length?("<table><thead><tr><th>view</th><th>target</th><th>query</th><th>description</th><th></th></tr></thead><tbody>"+
    views.map(v=>"<tr><td><code>"+esc(v.name)+"</code></td><td>"+esc(v.spec.target)+"</td><td><code>"+esc(v.queryHash.slice(0,12))+"…</code></td><td>"+esc(v.description||"")+'</td><td><button data-action="run-view" data-id="'+esc(v.name)+'">run</button></td></tr>').join("")+"</tbody></table>")
    :'<div class="empty">no saved views — save one with <code>agent-ledger views save NAME --spec query.json</code></div>';
  const pending=approvals.filter(a=>a.status==="pending").length;
  $("status").textContent=runs.length+" run(s) · "+pending+" pending approval(s)";
  $("stat-runs").textContent=runs.length;
  $("stat-pending").textContent=pending;
  $("stat-events").textContent=runs.reduce((n,r)=>n+(r.eventCount||0),0);
  $("approvals").innerHTML=approvals.length?("<table><thead><tr><th>id</th><th>tool</th><th>args</th><th>status</th><th></th></tr></thead><tbody>"+
    approvals.map(a=>"<tr><td><code>"+esc(a.id)+"</code></td><td><span class=kind>"+esc(a.tool)+"</span></td><td><code>"+esc(JSON.stringify(a.args))+"</code></td><td><span class='badge "+esc(a.status)+"'>"+esc(a.status)+"</span></td><td>"+
    (a.status==="pending"?'<button class="primary" data-action="approve" data-id="'+esc(a.id)+'">approve</button> <button class="deny" data-action="deny" data-id="'+esc(a.id)+'">deny</button>':esc(a.decidedBy||""))+"</td></tr>").join("")+"</tbody></table>")
    :'<div class="empty">no approvals queued — gated tool calls will appear here</div>';
  $("runs").innerHTML=runs.length?("<table><thead><tr><th>run</th><th>name</th><th>status</th><th>events</th><th>parent</th><th></th></tr></thead><tbody>"+
    runs.map(r=>"<tr><td><code>"+esc(r.runId)+"</code></td><td>"+esc(r.name)+"</td><td><span class='badge "+esc(r.status)+"'>"+esc(r.status)+"</span></td><td>"+r.eventCount+"</td><td>"+esc(r.parentRunId?r.parentRunId+" @"+r.forkedAtSeq:"—")+'</td><td><button data-action="show" data-id="'+esc(r.runId)+'">timeline</button> <button data-action="fork" data-id="'+esc(r.runId)+'">fork</button></td></tr>').join("")+"</tbody></table>")
    :'<div class="empty">no runs yet — run <code>agent-ledger demo</code> or start the MCP proxy</div>';
  for(const id of ["diff-a","diff-b"]){const sel=$(id);const cur=sel.value;
    sel.innerHTML=runs.map(r=>'<option value="'+esc(r.runId)+'">'+esc(r.name)+" ("+esc(r.runId)+")</option>").join("");
    if(cur)sel.value=cur;}
  if(runs.length>1)$("diff-b").selectedIndex=runs.length-1;
}
async function runView(name){
  try{
    const r=await api("/api/views/"+encodeURIComponent(name)+"/run");
    $("view-result").innerHTML="<p><span class=pill>"+esc(name)+"</span> "+r.count+" of "+r.total+" "+esc(r.target)+(r.truncated?" (truncated by limit)":"")+" · query <code>"+esc(r.queryHash.slice(0,12))+"…</code></p><pre>"+esc(JSON.stringify(r.results,null,2))+"</pre>";
  }catch(e){$("view-result").innerHTML='<p class="fatal">'+esc(e.message)+"</p>"}
}
async function decide(id,granted){await api("/api/approvals/"+encodeURIComponent(id),{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({granted})});load()}
async function fork(id){const r=await api("/api/runs/"+encodeURIComponent(id)+"/fork",{method:"POST",headers:{"content-type":"application/json"},body:"{}"});await load();show(r.runId)}
function eventRow(e){return "<tr><td>"+e.seq+"</td><td><span class=kind>"+esc(e.kind)+"</span></td><td>"+esc(e.tool||"")+"</td><td><code>"+esc(JSON.stringify(e.data))+"</code></td><td class=muted><code>"+esc(e.hash.slice(0,8))+"</code></td></tr>"}
async function show(id){
  if(tailSource){tailSource.close();tailSource=null}
  const d=await api("/api/runs/"+encodeURIComponent(id));
  tailSource=new EventSource("/api/runs/"+encodeURIComponent(id)+"/stream?after="+(d.events.length?d.events[d.events.length-1].seq:-1));
  tailSource.onmessage=ev=>{const e=JSON.parse(ev.data);const t=$("timeline").querySelector("tbody");
    if(t){const tr=document.createElement("tr");tr.innerHTML=eventRow(e).slice(4,-5);t.appendChild(tr)}};
  $("tl-title").textContent="— "+d.meta.name+" ("+id+") · chain "+(d.verify.ok?"✓ verified":"✗ "+d.verify.reason);
  $("timeline").className="";
  $("timeline").innerHTML="<table><thead><tr><th>seq</th><th>kind</th><th>tool</th><th>data</th><th>hash</th></tr></thead><tbody>"+
    d.events.map(eventRow).join("")+"</tbody></table>"+
    "<h3>Resume plan</h3><pre>"+esc(JSON.stringify(d.resume,null,2))+"</pre>";
}
async function runDiff(){
  const d=await api("/api/diff?a="+encodeURIComponent($("diff-a").value)+"&b="+encodeURIComponent($("diff-b").value));
  $("diff").innerHTML="<p>"+(d.identical?'<span class="pill ok">identical trajectory</span>':"<span class='pill fatal'>first fork: "+esc(d.firstFork.kind)+"</span> "+esc(d.firstFork.detail))+
    ' <span class="pill">signal '+d.signals.score+'</span><span class="pill fatal">fatal '+d.summary.fatal+'</span><span class="pill warn">warn '+d.summary.warn+"</span></p>"+
    "<table><thead><tr><th>baseline</th><th>kind / severity</th><th>candidate</th><th>detail</th></tr></thead><tbody>"+
    d.entries.map(e=>"<tr><td>"+(e.baselineSeq??"—")+" "+esc(e.tool||"")+'</td><td class="'+esc(e.severity)+'">'+esc(e.kind)+" / "+esc(e.severity)+"</td><td>"+(e.candidateSeq??"—")+" "+esc(e.tool||"")+"</td><td>"+esc(e.detail)+"</td></tr>").join("")+"</tbody></table>";
}
// No inline handlers anywhere: clicks are delegated and identifiers
// travel only in esc()'d data-id attributes, read back via dataset —
// a crafted view name / runId / approval id can never break out into
// a JS-string or handler context (stored-XSS hardening).
document.addEventListener("click",e=>{
  const b=e.target.closest&&e.target.closest("[data-action]");if(!b)return;
  const id=b.dataset.id;
  if(b.dataset.action==="theme")toggleTheme();
  else if(b.dataset.action==="refresh")load();
  else if(b.dataset.action==="diff")runDiff();
  else if(b.dataset.action==="run-view")runView(id);
  else if(b.dataset.action==="approve")decide(id,true);
  else if(b.dataset.action==="deny")decide(id,false);
  else if(b.dataset.action==="show")show(id);
  else if(b.dataset.action==="fork")fork(id);
});
$("search").addEventListener("input",load);
$("status-filter").addEventListener("change",load);
load().catch(e=>{$("status").textContent="error: "+e.message});
</script></body></html>`;
}


export function createConsoleServer(store: LedgerStore, opts: ConsoleServerOptions = {}): Server {
  const allowed = new Set(
    (opts.allowedHosts ?? []).map((h) => hostHeaderName(h) ?? h.toLowerCase()));
  return createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    // Host allowlist on every request (see header): a rebound attacker
    // domain arrives with its own name in Host even though it resolved
    // to 127.0.0.1, so it never reaches a route — reads included, since
    // the approval ids it needs for a grant are themselves secret.
    const hostName = hostHeaderName(req.headers.host);
    if (hostName === null || (!isLoopbackName(hostName) && !allowed.has(hostName))) {
      return json(403, { error: `refusing request with non-loopback Host ${JSON.stringify(req.headers.host ?? null)} (DNS-rebinding guard; pass allowedHosts / --allow-host to serve under another name)` });
    }
    // CSRF guard on state-changing requests: browsers always send Origin
    // on POST, and a cross-site simple request cannot forge a same-origin
    // one. Sec-Fetch-Site is checked too when present. No Origin at all
    // means a non-browser local client (curl/CLI) — same trust as the
    // store files themselves, so it is allowed.
    if (req.method === "POST") {
      const origin = req.headers.origin;
      let originOk = true;
      if (origin !== undefined) {
        try {
          originOk = new URL(origin).host.toLowerCase() === (req.headers.host ?? "").toLowerCase();
        } catch { originOk = false; }
      }
      const fetchSite = req.headers["sec-fetch-site"];
      if (!originOk || (fetchSite !== undefined && fetchSite !== "same-origin" && fetchSite !== "none")) {
        return json(403, { error: "refusing cross-origin POST to the local console (CSRF guard)" });
      }
    }
    const readBody = (): Promise<Record<string, unknown>> => new Promise((resolve) => {
      let buf = "";
      req.on("data", (d) => { buf += d; });
      req.on("end", () => { try { resolve(buf ? JSON.parse(buf) : {}); } catch { resolve({}); } });
    });
    void (async () => {
      try {
        if (req.method === "GET" && url.pathname === "/") {
          // Fresh nonce per response; no-store so a cached page can
          // never replay a stale nonce against a new header (or vice versa).
          const nonce = newConsoleNonce();
          res.writeHead(200, { "content-type": "text/html; charset=utf-8",
            "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
            "cache-control": "no-store",
            "content-security-policy": consoleCsp(nonce) });
          res.end(consoleHtml(nonce));
        } else if (req.method === "GET" && url.pathname === "/api/health") {
          const runs = store.listRuns();
          json(200, { ok: true, runs: runs.length,
            events: runs.reduce((n, r) => n + r.eventCount, 0),
            pendingApprovals: store.listApprovals("pending").length });
        } else if (req.method === "GET" && url.pathname === "/api/stats") {
          // Read-only aggregate. Pass the root path, not the store:
          // stats() constructs neither store nor index and creates
          // nothing. Invalid since/until (or since after until) is a
          // client error — 400 with the parser's message, never 500.
          try {
            json(200, stats(store.root, {
              since: url.searchParams.get("since") ?? undefined,
              until: url.searchParams.get("until") ?? undefined,
            }));
          } catch (err) {
            json(400, { error: err instanceof Error ? err.message : String(err) });
          }
        } else if (req.method === "GET" && url.pathname === "/api/doctor") {
          // Read-only integrity report, root path only (doctor()
          // constructs nothing, repairs nothing). An unhealthy store
          // is a successful report — 200 with ok:false — not an HTTP
          // error; there is no fix/repair endpoint.
          json(200, doctor(store.root));
        } else if (req.method === "GET" && url.pathname === "/api/runs") {
          const q = (url.searchParams.get("q") ?? "").toLowerCase().slice(0, 200);
          const status = url.searchParams.get("status") ?? "";
          json(200, store.listRuns().filter((r) =>
            (!status || r.status === status) &&
            (!q || r.name.toLowerCase().includes(q) || r.runId.toLowerCase().includes(q) ||
              Object.entries(r.labels).some(([k, v]) => `${k}=${v}`.toLowerCase().includes(q)))));
        } else if (req.method === "GET" && /^\/api\/runs\/[^/]+\/stream$/.test(url.pathname)) {
          // SSE live tail. Bounded: max 1000 events per connection, slow
          // clients are dropped when the socket buffer grows, heartbeat
          // comments keep proxies honest, Last-Event-ID resumes.
          const id = decodeURIComponent(url.pathname.split("/")[3]);
          store.readMeta(id); // 400 on unknown run before upgrading
          let after = Number(url.searchParams.get("after") ?? req.headers["last-event-id"] ?? -1);
          if (!Number.isFinite(after)) after = -1;
          res.writeHead(200, {
            "content-type": "text/event-stream", "cache-control": "no-cache",
            connection: "keep-alive", "x-content-type-options": "nosniff",
          });
          let sent = 0;
          let closed = false;
          const tick = () => {
            if (closed) return;
            try {
              for (const e of store.readEvents(id)) {
                if (e.seq <= after) continue;
                if (sent >= 1000 || res.writableLength > 1_000_000) { cleanup(); res.end(); return; }
                res.write(`id: ${e.seq}\ndata: ${JSON.stringify(e)}\n\n`);
                after = e.seq; sent += 1;
              }
            } catch { cleanup(); res.end(); }
          };
          const timer = setInterval(tick, 500);
          const heartbeat = setInterval(() => { if (!closed) res.write(": ping\n\n"); }, 15_000);
          const cleanup = () => { closed = true; clearInterval(timer); clearInterval(heartbeat); };
          req.on("close", cleanup);
          tick();
        } else if (req.method === "GET" && url.pathname.startsWith("/api/runs/")) {
          const id = decodeURIComponent(url.pathname.slice("/api/runs/".length));
          const events = store.readEvents(id);
          json(200, { meta: store.readMeta(id), events, verify: store.verify(id), resume: resumePlan(events) });
        } else if (req.method === "POST" && /^\/api\/runs\/[^/]+\/fork$/.test(url.pathname)) {
          const id = decodeURIComponent(url.pathname.split("/")[3]);
          const body = await readBody();
          json(201, store.fork(id, typeof body.atSeq === "number" ? body.atSeq : undefined,
            typeof body.name === "string" ? body.name : undefined));
        } else if (req.method === "GET" && url.pathname === "/api/diff") {
          const a = url.searchParams.get("a"), b = url.searchParams.get("b");
          if (!a || !b) return json(400, { error: "query params a and b are required" });
          json(200, diffRuns(store.readEvents(a), store.readEvents(b)));
        } else if (req.method === "GET" && url.pathname === "/api/views") {
          // Read-only: views are created/removed via CLI/library, never here.
          json(200, loadViewStore(viewsPath(store.root)).views);
        } else if (req.method === "GET" && /^\/api\/views\/[^/]+(\/run)?$/.test(url.pathname)) {
          const parts = url.pathname.split("/");
          const name = decodeURIComponent(parts[3]);
          const view = getView(loadViewStore(viewsPath(store.root)), name);
          if (!view) return json(404, { error: `no saved view named "${name}"` });
          if (parts[4] !== "run") return json(200, view);
          const idx = new LedgerIndex(store);
          try {
            json(200, idx.queryStructured(view.spec));
          } catch (err) {
            // Tampered chain: refuse (409) rather than serve stale results.
            json(err instanceof IndexVerificationError ? 409 : 400,
              { error: err instanceof Error ? err.message : String(err) });
          } finally { idx.close(); }
        } else if (req.method === "GET" && url.pathname === "/api/approvals") {
          json(200, store.listApprovals());
        } else if (req.method === "POST" && url.pathname.startsWith("/api/approvals/")) {
          const id = decodeURIComponent(url.pathname.slice("/api/approvals/".length));
          const body = await readBody();
          json(200, store.decideApproval(id, body.granted === true, "console"));
        } else {
          json(404, { error: "not found" });
        }
      } catch (err) {
        json(400, { error: err instanceof Error ? err.message : String(err) });
      }
    })();
  });
}

export function serveConsole(
  store: LedgerStore, port = 4317, host = "127.0.0.1", opts: ConsoleServerOptions = {},
): Promise<Server> {
  // Binding a specific non-loopback interface is an explicit choice to
  // serve under that name/address, so it joins the Host allowlist.
  // Wildcard binds (0.0.0.0/::) name no host: loopback + allowedHosts
  // only, never "whatever Host arrives".
  const allowedHosts = [...(opts.allowedHosts ?? [])];
  if (host !== "0.0.0.0" && host !== "::" && host !== "*") allowedHosts.push(host);
  const server = createConsoleServer(store, { allowedHosts });
  return new Promise((resolve) => server.listen(port, host, () => resolve(server)));
}
