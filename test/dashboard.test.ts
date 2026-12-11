import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createKeyring } from "../src/keyring.js";
import { Store } from "../src/store.js";
import { loadConfig, type Config } from "../src/config.js";
import { startDashboard } from "../src/dashboard.js";
import type { Server } from "node:http";

const dir = mkdtempSync(join(tmpdir(), "vb-dash-"));
const port = 23000 + Math.floor(Math.random() * 2000);
const cfg: Config = {
  ...loadConfig(join(dir, "missing.json")),
  name: "dash",
  dataDir: join(dir, "data"),
  dashboard: { host: "127.0.0.1", port, enabled: true },
  listen: { host: "127.0.0.1", port: port + 1, publicUrl: "http://dash.example:7787" },
  receiver: { enabled: false, appendOnlyDays: 7, defaultQuotaMB: 10, maxUploadMB: 10, rateLimitPerMinute: 30 },
};
const store = new Store(cfg.dataDir);
store.saveKeyring(createKeyring("dash").keyring);
let server: Server;

test("dashboard invite returns a QR code and restore reports a missing snapshot", async () => {
  server = startDashboard(cfg, store, null, () => new Date(NaN));
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const base = `http://127.0.0.1:${port}`;
  const page = await (await fetch(base + "/")).text();
  assert.match(page, /Invite a buddy/);
  assert.match(page, /Restore wizard/);
  assert.match(page, /Target health/);

  const denied = await fetch(base + "/api/invite", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  assert.equal(denied.status, 403);

  const inv = await fetch(base + "/api/invite", {
    method: "POST",
    headers: { "content-type": "application/json", "x-vaultbuddy": "1" },
    body: JSON.stringify({ name: "alex", quota: "50MB" }),
  });
  const body = await inv.json() as { invite: string; qr: string; fingerprint: string };
  assert.equal(inv.status, 200);
  assert.match(body.invite, /^vb1\./);
  assert.match(body.qr, /^data:image\/png;base64,/);
  assert.match(body.fingerprint, /^[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);

  const status = await (await fetch(base + "/api/status")).json() as { publicUrl: string; health: unknown[] };
  assert.equal(status.publicUrl, "http://dash.example:7787");
  assert.deepEqual(status.health, []);

  const restore = await fetch(base + "/api/restore", {
    method: "POST",
    headers: { "content-type": "application/json", "x-vaultbuddy": "1" },
    body: JSON.stringify({ id: "latest" }),
  });
  const restored = await restore.json() as { error?: string };
  assert.equal(restore.status, 500);
  assert.match(restored.error ?? "", /not found/);
});

after(() => {
  server?.closeAllConnections?.();
  server?.close();
});
