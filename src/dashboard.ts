/**
 * Tiny status dashboard. Binds to localhost by default.
 * Set VAULTBUDDY_DASHBOARD_TOKEN to require HTTP basic auth (any username).
 */
import { createServer, type IncomingMessage, type Server } from "node:http";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import QRCode from "qrcode";
import type { Config } from "./config.js";
import type { Store } from "./store.js";
import type { PeerServer } from "./peer/server.js";
import { runBackup, restoreSnapshot, verifyBackups } from "./backup.js";
import { fingerprint, safeEqual } from "./crypto.js";
import { groupHex, loadOrCreateTls } from "./cert.js";
import { issueInvite, parseSize } from "./pairing.js";
import { describeRestore } from "./restore-text.js";
import { log } from "./log.js";

export function startDashboard(cfg: Config, store: Store, peerServer: PeerServer | null, nextRun: () => Date): Server {
  const token = process.env.VAULTBUDDY_DASHBOARD_TOKEN;
  let busy: string | null = null;

  const status = () => {
    const kr = store.keyring();
    const s = store.state();
    const tlsPin = cfg.listen.tls ? loadOrCreateTls(store.dataDir, cfg.listen.tls).pin : peerServer?.tlsPin;
    return {
      node: { name: kr.name, nodeId: kr.nodeId, fingerprint: fingerprint(kr.identity.publicKey) },
      nextBackup: isNaN(+nextRun()) ? null : nextRun().toISOString(),
      busy,
      lastRun: s.lastRun ?? null,
      lastVerify: s.lastVerify ?? null,
      publicUrl: cfg.listen.publicUrl ?? "",
      tlsPin: tlsPin ? groupHex(tlsPin) : null,
      sources: cfg.sources.map((x) => ({ name: x.name, type: x.type })),
      buddies: s.peers.map((p) => ({ name: p.name, sendTo: p.sendTo, receiveFrom: p.receiveFrom, fingerprint: fingerprint(p.publicKey), pairedAt: p.pairedAt, tlsPin: p.tlsPin ? groupHex(p.tlsPin) : null })),
      folders: cfg.targets.filter((t) => t.type === "folder").map((t) => (t as { path: string }).path),
      hosting: peerServer?.hosted().map((h) => ({ name: h.peer.name, used: h.used, quota: h.peer.quotaBytes ?? cfg.receiver.defaultQuotaMB * 1048576, count: h.count, newest: h.newest })) ?? [],
      snapshots: s.snapshots.slice(-20).reverse(),
      health: (s.health ?? []).slice(-30).reverse(),
    };
  };

  const server = createServer(async (req, res) => {
   try {
    if (token) {
      const h = req.headers.authorization ?? "";
      const pass = h.startsWith("Basic ") ? Buffer.from(h.slice(6), "base64").toString().split(":").slice(1).join(":") : "";
      if (!safeEqual(Buffer.from(pass), Buffer.from(token))) {
        res.writeHead(401, { "www-authenticate": 'Basic realm="VaultBuddy"' });
        return res.end();
      }
    }
    const url = new URL(req.url ?? "/", "http://x");
    if (req.method === "GET" && url.pathname === "/api/status") {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify(status()));
    }
    if (req.method === "POST" && (url.pathname === "/api/backup" || url.pathname === "/api/verify" || url.pathname === "/api/invite" || url.pathname === "/api/restore")) {
      if (req.headers["x-vaultbuddy"] !== "1") {
        res.writeHead(403);
        return res.end();
      }
    }
    if (req.method === "POST" && (url.pathname === "/api/backup" || url.pathname === "/api/verify")) {
      if (busy) {
        res.writeHead(409, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: `${busy} already running` }));
      }
      busy = url.pathname === "/api/backup" ? "backup" : "restore test";
      const job = url.pathname === "/api/backup" ? runBackup(cfg, store) : verifyBackups(cfg, store);
      job.catch((e) => log.error(`${busy} failed:`, (e as Error).message)).finally(() => (busy = null));
      res.writeHead(202, { "content-type": "application/json" });
      return res.end(JSON.stringify({ started: busy }));
    }
    if (req.method === "POST" && url.pathname === "/api/invite") {
      const body = JSON.parse((await readBody(req)).toString("utf8") || "{}") as { name?: string; quota?: string; url?: string; hours?: number };
      const name = (body.name ?? "").trim();
      if (!name) {
        res.writeHead(400, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: "name is required" }));
      }
      const kr = store.keyring();
      const inviteUrl = (body.url ?? cfg.listen.publicUrl ?? "").trim();
      if (!inviteUrl) {
        res.writeHead(400, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: "url is required (or set listen.publicUrl)" }));
      }
      const tlsPin = cfg.listen.tls ? loadOrCreateTls(store.dataDir, cfg.listen.tls).pin : undefined;
      const invite = issueInvite(store, kr, {
        name,
        quotaBytes: parseSize(body.quota || `${cfg.receiver.defaultQuotaMB}MB`),
        url: inviteUrl,
        hours: Number(body.hours) || 72,
        tlsPin,
      });
      const qr = await QRCode.toDataURL(invite, { margin: 1, width: 280, errorCorrectionLevel: "M" });
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ invite, fingerprint: fingerprint(kr.identity.publicKey), tlsPin: tlsPin ? groupHex(tlsPin) : null, qr }));
    }
    if (req.method === "POST" && url.pathname === "/api/restore") {
      if (busy) {
        res.writeHead(409, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: `${busy} already running` }));
      }
      const body = JSON.parse((await readBody(req)).toString("utf8") || "{}") as { id?: string };
      const id = (body.id || "latest").trim();
      if (id !== "latest" && !/^[A-Za-z0-9._-]{1,100}$/.test(id)) {
        res.writeHead(400, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: "bad snapshot id" }));
      }
      busy = "restore";
      try {
        const dest = join(store.dataDir, "restores", String(Date.now()));
        await mkdir(join(store.dataDir, "restores"), { recursive: true });
        const r = await restoreSnapshot(cfg, store, id, dest);
        const reveal = mayRevealPassword(req, !!token);
        const instructions = describeRestore(dest, r.manifest, reveal ? store.keyring().exportPassword : null);
        res.writeHead(r.problems.length ? 422 : 200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ id: r.id, out: dest, problems: r.problems, instructions }));
      } catch (e) {
        res.writeHead(500, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: (e as Error).message }));
      } finally {
        busy = null;
      }
    }
    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'" });
      return res.end(PAGE);
    }
    res.writeHead(404);
    res.end();
   } catch (e) {
    log.error("dashboard:", (e as Error).message);
    if (!res.headersSent) {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: (e as Error).message }));
    } else res.end();
   }
  });
  server.requestTimeout = 0;
  server.listen(cfg.dashboard.port, cfg.dashboard.host, () => log.info(`dashboard on http://${cfg.dashboard.host}:${cfg.dashboard.port}`));
  return server;
}

function mayRevealPassword(req: IncomingMessage, tokenConfigured: boolean): boolean {
  if (tokenConfigured) return true;
  const ip = req.socket.remoteAddress ?? "";
  return ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1";
}

function readBody(req: IncomingMessage, limit = 64 * 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let n = 0;
    req.on("data", (c: Buffer) => {
      n += c.length;
      if (n > limit) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

const PAGE = /* html */ `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VaultBuddy</title>
<style>
:root{--bg:#0f1115;--panel:#171a21;--line:#262b36;--fg:#e6e8ee;--mut:#8a93a6;--ok:#3ecf8e;--bad:#ff5d5d;--acc:#5b8cff}
@media (prefers-color-scheme:light){:root{--bg:#f6f7f9;--panel:#fff;--line:#e3e6ec;--fg:#151821;--mut:#5f6878}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1040px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:22px}
h1{font-size:20px;margin:0;letter-spacing:-.01em}h1 span{color:var(--acc)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--mut)}
.sp{flex:1}button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer}
button.sec{background:transparent;color:var(--fg);border:1px solid var(--line)}button:disabled{opacity:.5;cursor:default}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:0 0 10px}
.big{font-size:18px;font-weight:600}.ok{color:var(--ok)}.bad{color:var(--bad)}
.pill{display:inline-block;padding:1px 8px;border-radius:99px;border:1px solid var(--line);font-size:12px;color:var(--mut);margin-right:4px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:7px 6px;border-top:1px solid var(--line);font-size:13px;vertical-align:top}th{color:var(--mut);font-weight:500;border-top:0}
.bar{height:6px;background:var(--line);border-radius:4px;overflow:hidden;margin-top:6px}.bar>i{display:block;height:100%;background:var(--acc)}
pre{white-space:pre-wrap;margin:6px 0 0;font-size:12px;color:var(--mut)}
label{display:block;margin:8px 0 4px;color:var(--mut);font-size:12px}
input,select,textarea{width:100%;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px;font:inherit}
textarea{min-height:72px;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace}
.row{display:flex;gap:8px;align-items:end}.row>*{flex:1}
.qr{width:220px;height:220px;background:#fff;border-radius:8px;margin-top:10px}
.full{grid-column:1/-1}
</style></head><body><main>
<header><h1>Vault<span>Buddy</span></h1><span class="mono" id="node"></span><div class="sp"></div>
<button class="sec" id="v">Run restore test</button><button id="b">Back up now</button></header>
<div class="grid">
 <div class="card"><h2>Last backup</h2><div id="last" class="big">—</div><pre id="lastmsg"></pre><div class="mono" id="next"></div></div>
 <div class="card"><h2>Last restore test</h2><div id="ver" class="big">—</div><pre id="vermsg"></pre></div>
 <div class="card"><h2>My buddies</h2><div id="buddies"></div></div>
 <div class="card"><h2>Storing for others</h2><div id="hosting"></div></div>
 <div class="card full"><h2>Invite a buddy</h2>
  <div class="row"><div><label>Their name</label><input id="iname" placeholder="alex"></div>
  <div><label>Quota</label><input id="iquota" value="1GB"></div></div>
  <label>URL they will use to reach this NAS</label><input id="iurl" placeholder="http://nas.tailnet.ts.net:7787">
  <div style="margin-top:10px"><button id="invite">Create invite</button></div>
  <p class="mono" id="ifp"></p>
  <textarea id="icode" readonly hidden></textarea>
  <img id="iqr" class="qr" alt="" hidden>
 </div>
 <div class="card full"><h2>Restore wizard</h2>
  <label>Snapshot</label><select id="rsel"></select>
  <div style="margin-top:10px"><button class="sec" id="restore">Decrypt on this NAS</button></div>
  <pre id="rout"></pre>
 </div>
 <div class="card full"><h2>Target health</h2><table><thead><tr><th>When</th><th>Kind</th><th>Target</th><th>Result</th></tr></thead><tbody id="health"></tbody></table></div>
 <div class="card full"><h2>Recent snapshots</h2><table><thead><tr><th>Snapshot</th><th>Items</th><th>Size</th><th>Targets</th><th>Verified</th></tr></thead><tbody id="snaps"></tbody></table></div>
</div></main>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ago=t=>{if(!t)return"never";const s=(Date.now()-Date.parse(t))/1e3;return s<90?"just now":s<5400?Math.round(s/60)+" min ago":s<129600?Math.round(s/3600)+" h ago":Math.round(s/86400)+" days ago"};
const sz=n=>n>1048576?(n/1048576).toFixed(1)+" MiB":(n/1024).toFixed(1)+" KiB";
async function load(){
 const s=await (await fetch("/api/status")).json();
 $("node").textContent=s.node.name+" · "+s.node.nodeId+" · key "+s.node.fingerprint+(s.tlsPin?" · tls "+s.tlsPin:"");
 $("last").innerHTML=s.lastRun?'<span class="'+(s.lastRun.ok?"ok":"bad")+'">'+(s.lastRun.ok?"✓ OK":"✗ Failed")+"</span> · "+ago(s.lastRun.at):"No backups yet";
 $("lastmsg").textContent=s.lastRun?.message??"";
 $("next").textContent=s.busy?("Running: "+s.busy+"…"):s.nextBackup?"Next scheduled: "+new Date(s.nextBackup).toLocaleString():"Receive-only node (no sources configured)";
 $("ver").innerHTML=s.lastVerify?'<span class="'+(s.lastVerify.ok?"ok":"bad")+'">'+(s.lastVerify.ok?"✓ Passed":"✗ Failed")+"</span> · "+ago(s.lastVerify.at):"Never run";
 $("vermsg").textContent=s.lastVerify?.message??"";
 if(!$("iurl").value&&s.publicUrl)$("iurl").value=s.publicUrl;
 const out=s.buddies.filter(b=>b.sendTo).map(b=>'<div><b>'+esc(b.name)+'</b> <span class="mono">'+b.fingerprint+(b.tlsPin?" · tls "+esc(b.tlsPin):"")+'</span></div>').join("");
 $("buddies").innerHTML=(out||'<div class="mono">No buddies yet — create an invite or run <b>vaultbuddy pair</b></div>')+(s.folders.length?'<div style="margin-top:8px">'+s.folders.map(f=>'<span class="pill">folder</span><span class="mono">'+esc(f)+'</span>').join("<br>")+"</div>":"");
 $("hosting").innerHTML=s.hosting.length?s.hosting.map(h=>'<div style="margin-bottom:10px"><b>'+esc(h.name)+'</b> <span class="mono">'+h.count+' snapshots · last '+ago(h.newest)+'</span><div class="mono">'+sz(h.used)+' of '+sz(h.quota)+'</div><div class="bar"><i style="width:'+Math.min(100,h.used/h.quota*100).toFixed(1)+'%"></i></div></div>').join(""):'<div class="mono">Nobody backs up to you yet.</div>';
 const sel=$("rsel"), prev=sel.value;
 sel.innerHTML=(s.snapshots.length?s.snapshots.map(r=>'<option value="'+esc(r.id)+'">'+esc(r.id)+'</option>').join(""):'<option value="latest">latest</option>');
 if(prev)sel.value=prev;
 $("snaps").innerHTML=s.snapshots.map(r=>{const t=Object.entries(r.targets).map(([k,v])=>'<span class="pill '+(v.status==="ok"?"ok":"bad")+'" title="'+esc(v.error||k)+'">'+esc(k.split(":")[0])+" "+(v.status==="ok"?"✓":"✗")+"</span>").join("");const items=r.sources.reduce((a,x)=>a+(x.items||0),0);return "<tr><td class=mono>"+esc(r.id)+"</td><td>"+items+"</td><td>"+sz(r.size)+"</td><td>"+t+"</td><td>"+(r.verifiedAt?'<span class=ok>✓</span> '+ago(r.verifiedAt):"—")+"</td></tr>"}).join("")||'<tr><td colspan=5 class=mono>No snapshots yet</td></tr>';
 $("health").innerHTML=(s.health||[]).map(h=>"<tr><td>"+ago(h.at)+"</td><td>"+esc(h.kind)+"</td><td class=mono>"+esc(h.target)+"</td><td class="+(h.ok?"ok":"bad")+">"+(h.ok?"✓":"✗")+" "+esc(h.message)+"</td></tr>").join("")||'<tr><td colspan=4 class=mono>No history yet</td></tr>';
 $("b").disabled=$("v").disabled=!!s.busy||!s.sources.length;
 $("restore").disabled=!!s.busy;
}
async function act(p){await fetch(p,{method:"POST",headers:{"x-vaultbuddy":"1"}});load()}
$("b").onclick=()=>act("/api/backup");$("v").onclick=()=>act("/api/verify");
$("invite").onclick=async()=>{
 const r=await fetch("/api/invite",{method:"POST",headers:{"content-type":"application/json","x-vaultbuddy":"1"},body:JSON.stringify({name:$("iname").value,quota:$("iquota").value,url:$("iurl").value})});
 const j=await r.json();
 if(!r.ok){$("ifp").textContent=j.error||"invite failed";return}
 $("icode").hidden=false;$("icode").value=j.invite;
 $("iqr").hidden=false;$("iqr").src=j.qr;$("iqr").alt="Invite QR code";
 $("ifp").textContent="Key fingerprint "+j.fingerprint+(j.tlsPin?" · TLS pin "+j.tlsPin:"")+". Read the fingerprint to them once.";
};
$("restore").onclick=async()=>{
 $("rout").textContent="Restoring…";
 const r=await fetch("/api/restore",{method:"POST",headers:{"content-type":"application/json","x-vaultbuddy":"1"},body:JSON.stringify({id:$("rsel").value||"latest"})});
 const j=await r.json();
 $("rout").textContent=j.error||((j.problems&&j.problems.length?"Integrity problems:\\n"+j.problems.join("\\n")+"\\n\\n":"")+(j.instructions||""));
 load();
};
load();setInterval(load,5000);
</script></body></html>`;
