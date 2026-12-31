import { createServer, type Server } from "node:http";
import { diffRuns } from "./diff.js";
import { resumePlan } from "./replay.js";
import type { LedgerStore } from "./store.js";

/**
 * Local web console: one static HTML page + a small JSON API, served by
 * node:http with zero dependencies. Binds to 127.0.0.1 by default — this is
 * a local-first tool, the ledger never leaves the machine unless you
 * explicitly export a replay bundle.
 *
 *   GET  /                        console UI (runs / timeline / approvals / diff)
 *   GET  /api/runs                run list
 *   GET  /api/runs/:id            meta + events + verify + resume plan
 *   GET  /api/diff?a=<id>&b=<id>  trajectory diff
 *   GET  /api/approvals           approval queue
 *   POST /api/approvals/:id       {granted: boolean}
 *   POST /api/runs/:id/fork       {atSeq?: number, name?: string}
 */

export function consoleHtml(): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-ledger console</title>
<style>
:root{color-scheme:light dark}body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;margin:0;padding:20px;max-width:1100px;margin-inline:auto}
h1{font-size:20px}h2{font-size:15px;margin-top:28px}table{border-collapse:collapse;width:100%;font-size:13px}
td,th{border:1px solid #8884;padding:5px 8px;text-align:left;vertical-align:top}tr:hover{background:#8881}
button{font:inherit;cursor:pointer;padding:2px 10px}.badge{padding:0 6px;border:1px solid #8886;border-radius:8px}
.fatal{color:#d33;font-weight:bold}.warn{color:#c80}.ok{color:#2a2}pre{overflow:auto;background:#8881;padding:10px;font-size:12px}
.muted{opacity:.65}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
</style></head><body>
<h1>agent-ledger <span class="muted">local console</span></h1>
<div class="row"><button onclick="load()">↻ refresh</button>
<input id="search" type="search" placeholder="search runs (name / id / label)" oninput="load()">
<select id="status-filter" onchange="load()"><option value="">any status</option><option>running</option><option>finished</option><option>failed</option><option>forked</option></select>
<span id="status" class="muted"></span></div>
<h2>Approvals <span class="muted">(require_approval queue)</span></h2><div id="approvals">…</div>
<h2>Runs</h2><div id="runs">…</div>
<h2>Timeline <span id="tl-title" class="muted"></span></h2><div id="timeline" class="muted">select a run</div>
<h2>Diff</h2>
<div class="row"><select id="diff-a"></select> → <select id="diff-b"></select>
<button onclick="runDiff()">diff</button></div><div id="diff"></div>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
async function api(path,opts){const r=await fetch(path,opts);if(!r.ok)throw new Error(await r.text());return r.json()}
let tailSource=null;
async function load(){
  const q=encodeURIComponent($("search").value||""),st=encodeURIComponent($("status-filter").value||"");
  const [runs,approvals]=await Promise.all([api("/api/runs?q="+q+"&status="+st),api("/api/approvals")]);
  $("status").textContent=runs.length+" run(s), "+approvals.filter(a=>a.status==="pending").length+" pending approval(s)";
  $("approvals").innerHTML=approvals.length?("<table><tr><th>id</th><th>tool</th><th>args</th><th>status</th><th></th></tr>"+
    approvals.map(a=>"<tr><td>"+esc(a.id)+"</td><td>"+esc(a.tool)+"</td><td><code>"+esc(JSON.stringify(a.args))+"</code></td><td>"+esc(a.status)+"</td><td>"+
    (a.status==="pending"?'<button onclick="decide(\\''+a.id+'\\',true)">approve</button> <button onclick="decide(\\''+a.id+'\\',false)">deny</button>':esc(a.decidedBy||""))+"</td></tr>").join("")+"</table>")
    :'<span class="muted">none</span>';
  $("runs").innerHTML=runs.length?("<table><tr><th>run</th><th>name</th><th>status</th><th>events</th><th>parent</th><th></th></tr>"+
    runs.map(r=>"<tr><td><code>"+esc(r.runId)+"</code></td><td>"+esc(r.name)+"</td><td><span class=badge>"+esc(r.status)+"</span></td><td>"+r.eventCount+"</td><td>"+esc(r.parentRunId?r.parentRunId+" @"+r.forkedAtSeq:"")+'</td><td><button onclick="show(\\''+r.runId+'\\')">timeline</button> <button onclick="fork(\\''+r.runId+'\\')">fork</button></td></tr>').join("")+"</table>")
    :'<span class="muted">no runs yet — run <code>agent-ledger demo</code> or start the MCP proxy</span>';
  for(const id of ["diff-a","diff-b"]){const sel=$(id);const cur=sel.value;
    sel.innerHTML=runs.map(r=>'<option value="'+esc(r.runId)+'">'+esc(r.name)+" ("+esc(r.runId)+")</option>").join("");
    if(cur)sel.value=cur;}
  if(runs.length>1)$("diff-b").selectedIndex=runs.length-1;
}
async function decide(id,granted){await api("/api/approvals/"+id,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({granted})});load()}
async function fork(id){const r=await api("/api/runs/"+id+"/fork",{method:"POST",headers:{"content-type":"application/json"},body:"{}"});await load();show(r.runId)}
async function show(id){
  if(tailSource){tailSource.close();tailSource=null}
  const d=await api("/api/runs/"+id);
  // Live tail: append new events as they land (SSE, capped server-side).
  tailSource=new EventSource("/api/runs/"+encodeURIComponent(id)+"/stream?after="+(d.events.length?d.events[d.events.length-1].seq:-1));
  tailSource.onmessage=ev=>{const e=JSON.parse(ev.data);const t=$("timeline").querySelector("table");
    if(t){const tr=document.createElement("tr");tr.innerHTML="<td>"+e.seq+"</td><td>"+esc(e.kind)+"</td><td>"+esc(e.tool||"")+"</td><td><code>"+esc(JSON.stringify(e.data))+"</code></td><td class=muted>"+esc(e.hash.slice(0,8))+"</td>";t.appendChild(tr)}};
  $("tl-title").textContent="— "+d.meta.name+" ("+id+") · chain "+(d.verify.ok?"✓ verified":"✗ "+d.verify.reason);
  $("timeline").innerHTML="<table><tr><th>seq</th><th>kind</th><th>tool</th><th>data</th><th>hash</th></tr>"+
    d.events.map(e=>"<tr><td>"+e.seq+"</td><td>"+esc(e.kind)+"</td><td>"+esc(e.tool||"")+"</td><td><code>"+esc(JSON.stringify(e.data))+"</code></td><td class=muted>"+esc(e.hash.slice(0,8))+"</td></tr>").join("")+"</table>"+
    "<h3>Resume plan</h3><pre>"+esc(JSON.stringify(d.resume,null,2))+"</pre>";
}
async function runDiff(){
  const d=await api("/api/diff?a="+encodeURIComponent($("diff-a").value)+"&b="+encodeURIComponent($("diff-b").value));
  $("diff").innerHTML="<p>"+(d.identical?'<span class=ok>identical</span>':"first fork: <b>"+esc(d.firstFork.kind)+"</b> "+esc(d.firstFork.detail))+
    " · signal score "+d.signals.score+" · fatal "+d.summary.fatal+" · warn "+d.summary.warn+"</p>"+
    "<table><tr><th>baseline</th><th>kind / severity</th><th>candidate</th><th>detail</th></tr>"+
    d.entries.map(e=>"<tr><td>"+(e.baselineSeq??"—")+" "+esc(e.tool||"")+'</td><td class="'+esc(e.severity)+'">'+esc(e.kind)+" / "+esc(e.severity)+"</td><td>"+(e.candidateSeq??"—")+" "+esc(e.tool||"")+"</td><td>"+esc(e.detail)+"</td></tr>").join("")+"</table>";
}
load().catch(e=>{$("status").textContent="error: "+e.message});
</script></body></html>`;
}

export function createConsoleServer(store: LedgerStore): Server {
  return createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    const readBody = (): Promise<Record<string, unknown>> => new Promise((resolve) => {
      let buf = "";
      req.on("data", (d) => { buf += d; });
      req.on("end", () => { try { resolve(buf ? JSON.parse(buf) : {}); } catch { resolve({}); } });
    });
    void (async () => {
      try {
        if (req.method === "GET" && url.pathname === "/") {
          res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
          res.end(consoleHtml());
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

export function serveConsole(store: LedgerStore, port = 4317, host = "127.0.0.1"): Promise<Server> {
  const server = createConsoleServer(store);
  return new Promise((resolve) => server.listen(port, host, () => resolve(server)));
}
