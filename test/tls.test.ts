/**
 * Buddy endpoint over the built-in self-signed certificate.
 * A wrong pin is refused before the invite token is spent.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import https from "node:https";

const ROOT = resolve(import.meta.dirname, "../..");
const CLI = join(ROOT, "dist/cli.js");
const T = mkdtempSync(join(tmpdir(), "vb-tls-"));
const PORT = 25000 + Math.floor(Math.random() * 1500);
const URL = `https://127.0.0.1:${PORT}`;

function writeCfg(name: string, cfg: object) {
  const p = join(T, `${name}.json`);
  writeFileSync(p, JSON.stringify(cfg, null, 2));
  return p;
}
function vb(cfgPath: string, ...args: string[]) {
  const r = spawnSync(process.execPath, ["--no-warnings", CLI, ...args, "--config", cfgPath], { encoding: "utf8", timeout: 60_000 });
  return { code: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}

let daemon: ChildProcess;
let cfgA: string;
let cfgB: string;
let lastErr = "";

function ping(): Promise<boolean> {
  const cert = join(T, "b-data", "tls", "cert.pem");
  if (!existsSync(cert)) return Promise.resolve(false);
  const ca = readFileSync(cert);
  return new Promise((resolvePromise) => {
    const req = https.get({ host: "127.0.0.1", port: PORT, path: "/v1/health", ca, servername: "localhost" }, (res) => {
      res.resume();
      resolvePromise(res.statusCode === 200);
    });
    req.on("error", (e) => {
      lastErr = e.message;
      resolvePromise(false);
    });
  });
}

before(async () => {
  cfgB = writeCfg("b", {
    name: "tls-nas", dataDir: join(T, "b-data"),
    listen: { host: "127.0.0.1", port: PORT, publicUrl: URL, tls: true },
    dashboard: { enabled: false },
    receiver: { enabled: true, appendOnlyDays: 7, defaultQuotaMB: 20, maxUploadMB: 20 },
  });
  cfgA = writeCfg("a", {
    name: "joiner", dataDir: join(T, "a-data"),
    dashboard: { enabled: false },
    receiver: { enabled: false },
  });
  vb(cfgA, "init");
  vb(cfgB, "init");
  daemon = spawn(process.execPath, ["--no-warnings", CLI, "daemon", "--config", cfgB], { stdio: "pipe" });
  for (let i = 0; i < 50; i++) {
    if (await ping()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`TLS daemon did not come up (${lastErr})`);
});

after(() => daemon?.kill());

test("a wrong TLS pin is refused and does not burn the invite", () => {
  const inv = vb(cfgB, "invite", "--name", "joiner", "--url", URL, "--quota", "10MB");
  assert.equal(inv.code, 0, inv.out);
  const token = inv.out.match(/(vb1\.[A-Za-z0-9_-]+)/)![1];
  const payload = JSON.parse(Buffer.from(token.slice(4), "base64url").toString());
  assert.equal(typeof payload.c, "string");
  assert.equal(payload.c.length, 64);
  payload.c = "ab".repeat(32);
  const bad = "vb1." + Buffer.from(JSON.stringify(payload)).toString("base64url");
  const refused = vb(cfgA, "pair", bad);
  assert.notEqual(refused.code, 0);
  assert.match(refused.out, /pin mismatch|certificate/i);
  const ok = vb(cfgA, "pair", token);
  assert.equal(ok.code, 0, ok.out);
  assert.match(ok.out, /Paired with "tls-nas"/);
  assert.match(ok.out, /recovery bundle stored/);
});
