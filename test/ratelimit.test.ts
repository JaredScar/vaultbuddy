import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createKeyring } from "../src/keyring.js";
import { Store } from "../src/store.js";
import { loadConfig } from "../src/config.js";
import { PeerServer } from "../src/peer/server.js";
import { RateLimiter } from "../src/peer/ratelimit.js";

test("sliding window stops the request after the limit", () => {
  const lim = new RateLimiter();
  assert.equal(lim.allow("a", 2), true);
  assert.equal(lim.allow("a", 2), true);
  assert.equal(lim.allow("a", 2), false);
  assert.equal(lim.allow("b", 2), true);
});

const dir = mkdtempSync(join(tmpdir(), "vb-rate-"));
const port = 21000 + Math.floor(Math.random() * 2000);
const cfgPath = join(dir, "cfg.json");
writeFileSync(cfgPath, JSON.stringify({
  name: "rate",
  dataDir: join(dir, "data"),
  listen: { host: "127.0.0.1", port },
  dashboard: { enabled: false },
  receiver: { enabled: true, rateLimitPerMinute: 2, appendOnlyDays: 7, defaultQuotaMB: 10, maxUploadMB: 10 },
}));
const cfg = loadConfig(cfgPath);
const store = new Store(cfg.dataDir);
store.saveKeyring(createKeyring("rate").keyring);
const server = new PeerServer(cfg, store);

test("every peer endpoint is rate limited", async () => {
  await server.listen();
  const codes: number[] = [];
  for (let i = 0; i < 3; i++) {
    const res = await fetch(`http://127.0.0.1:${port}/v1/health`);
    await res.text();
    codes.push(res.status);
  }
  assert.deepEqual(codes, [200, 200, 429]);
  const blocked = await fetch(`http://127.0.0.1:${port}/v1/health`);
  await blocked.text();
  assert.equal(blocked.headers.get("retry-after"), "60");
});

after(() => server.close());
